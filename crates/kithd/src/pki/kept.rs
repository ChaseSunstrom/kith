//! The CA's files, as the node that holds it keeps them, taken out for the owner's sealed copy
//! (`store_copy::ca`, T-1844) and put back from one: the cluster CA's pair, and those of the two
//! local roots beside it (`Ca::lan_root`, `Ca::lan`) where they were made. The text is wiped when it is dropped.

use super::*;
use zeroize::Zeroizing;

/// Each file a copy may hold, in the one order it holds them.
const FILES: [&str; 7] = [
    "ca.crt",
    "ca.key",
    "lan.crt",
    "lan.key",
    "lan-ca.crt",
    "lan-ca.key",
    LAN_DOMAINS,
];
/// The domains the LAN CA's certificate was made for (`Ca::lan`).
const LAN_DOMAINS: &str = "lan-ca.domains";

type Checked<T> = Result<T, &'static str>;

#[derive(Default)]
pub struct Kept(Vec<(&'static str, Zeroizing<String>)>);

/// Is `key` the one the certificate `cert` is for? (Compared, not signed with: no clock is asked.)
fn fits(cert: &str, key: &str) -> bool {
    let Ok(der) = ca_cert(cert) else { return false };
    let (Ok(cert), Ok(key)) = (webpki::EndEntityCert::try_from(&der), KeyPair::from_pem(key)) else {
        return false;
    };
    cert.subject_public_key_info().as_ref() == rcgen::PublicKeyData::subject_public_key_info(&key).as_slice()
}

impl Kept {
    /// Adds the file `name`: one of [`FILES`], after those already here.
    pub fn add(&mut self, name: &str, text: Zeroizing<String>) -> Checked<()> {
        let place = |name: &str| FILES.iter().position(|file| *file == name);
        let at = place(name).ok_or("a file that no copy of a CA has")?;
        if self.0.last().is_some_and(|(last, _)| place(last) >= Some(at)) {
            return Err("a file twice, or out of its order");
        }
        self.0.push((FILES[at], text));
        Ok(())
    }

    pub fn files(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.0.iter().map(|(name, text)| (*name, text.as_str()))
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.files().find(|(file, _)| *file == name).map(|(_, text)| text)
    }

    /// Is this a CA whole, each certificate with its own key? The cluster's id (the print of the CA's
    /// certificate), and when that certificate ends (seconds since 1970).
    pub fn check(&self) -> Checked<(String, u64)> {
        let (Some(cert), Some(key)) = (self.get("ca.crt"), self.get("ca.key")) else {
            return Err("no CA key with its certificate in it");
        };
        if !fits(cert, key) {
            return Err("the CA key is not its certificate's");
        }
        match (self.get("lan.crt"), self.get("lan.key")) {
            (None, None) => {}
            (Some(cert), Some(key)) if fits(cert, key) => {}
            _ => return Err("the root for .kith.local (lan.key) is not whole, or not its certificate's"),
        }
        match (self.get("lan-ca.crt"), self.get("lan-ca.key"), self.get(LAN_DOMAINS)) {
            (None, None, None) => {}
            // (Its certificate is made again from the key where it is missing: `Ca::lan`.)
            (None, Some(key), None) if KeyPair::from_pem(key).is_ok() => {}
            (Some(cert), Some(key), Some(_)) if fits(cert, key) => {}
            _ => return Err("the CA for the LAN domains (lan-ca.key) is not whole, or not its certificate's"),
        }
        let ends = ca_cert(cert).ok().and_then(|der| validity(&der)).map(|(_, to)| to);
        let id = fingerprint(cert).map_err(|_| "the CA's certificate cannot be read")?;
        Ok((id, ends.ok_or("the CA's certificate has no end")?))
    }

    /// This CA in `dir`, the directory a node keeps its identity in, which must be new or empty; and
    /// there, from this CA, the certificate of the node `name` (born by the index `born`). So the
    /// cluster keeps its id, and with it the admin's key and every certificate it gave out.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the restore of a cluster is to use it: T-1839")
    )]
    pub fn found(&self, dir: &Path, name: &str, born: Option<u64>) -> Fallible<(Identity, Ca)> {
        self.check()?;
        let cert = self.get("ca.crt").unwrap_or_default().to_string();
        let ca = Ca {
            key: tls(
                "reading the CA key",
                KeyPair::from_pem(self.get("ca.key").unwrap_or_default()),
            )?,
            cert: cert.clone(),
            dir: Some(dir.to_path_buf()),
            lan: Mutex::new(None),
            root: Mutex::new(None),
        };
        let (node, key) = ca.issue_node(name, born)?;
        let made = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
        tls(&format!("creating {}", dir.display()), made)?;
        if tls(&format!("reading {}", dir.display()), std::fs::read_dir(dir))?
            .next()
            .is_some()
        {
            return Err(format!(
                "{} is not empty: a copy of the CA is opened into no other node's identity",
                dir.display()
            ));
        }
        for (file, text) in self.files().filter(|(file, _)| file.starts_with("lan")) {
            write_private(&dir.join(file), text)?;
        }
        let me = Identity {
            name: name.into(),
            ca: cert,
            cert: node,
            key,
        };
        // (Its `node.crt` comes last: a directory cut short has none, and is not empty, so it is refused above.)
        save(dir, &me, Some(&ca))?;
        Ok((me, ca))
    }
}

impl Ca {
    /// The files of this CA as they are now. A local root that was never made is not in them, and none is
    /// made for it. One that is not whole is refused, by name: it is the owner's to settle (`Ca::lan_root`).
    pub fn kept(&self) -> Checked<Kept> {
        // (Both held: neither root is made or replaced while its files are read.)
        let _root = self.root.lock().unwrap_or_else(|e| e.into_inner());
        let _lan = self.lan.lock().unwrap_or_else(|e| e.into_inner());
        let read = |file: &str| match read_optional(self.dir.as_deref(), file) {
            Ok(text) => Ok(text.map(Zeroizing::new)),
            Err(_) => Err("a file beside the CA key cannot be read"),
        };
        let mut kept = Kept::default();
        kept.add("ca.crt", Zeroizing::new(self.cert.clone()))?;
        kept.add("ca.key", Zeroizing::new(self.key.serialize_pem()))?;
        for file in ["lan.crt", "lan.key"] {
            if let Some(text) = read(file)? {
                kept.add(file, text)?;
            }
        }
        if let Some(key) = read("lan-ca.key")? {
            // (Its certificate only with the domains it is for, and for this key: else it is made again, as at a start.)
            let made = match (read("lan-ca.crt")?, read(LAN_DOMAINS)?) {
                (Some(cert), Some(domains)) if fits(&cert, &key) => Some((cert, domains)),
                _ => None,
            };
            let (cert, domains) = made.unzip();
            for (file, text) in [("lan-ca.crt", cert), ("lan-ca.key", Some(key)), (LAN_DOMAINS, domains)] {
                if let Some(text) = text {
                    kept.add(file, text)?;
                }
            }
        }
        kept.check()?;
        Ok(kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::Scratch;

    fn with(kept: &Kept, change: impl Fn(&str, &str) -> Option<String>) -> Kept {
        let mut other = Kept::default();
        for (name, text) in kept.files() {
            if let Some(text) = change(name, text) {
                other.add(name, Zeroizing::new(text)).unwrap();
            }
        }
        other
    }

    #[test]
    fn a_ca_kept_and_put_back_is_the_same_ca_with_its_local_roots() {
        let (old, new) = (Scratch::new("kith-ca-kept"), Scratch::new("kith-ca-back"));
        let ca = Ca::create().unwrap().keep_in(&old);
        // Nothing is made for a copy: a root that no one asked for yet is not in it.
        let bare = ca.kept().unwrap();
        assert_eq!(
            bare.files().map(|(name, _)| name).collect::<Vec<_>>(),
            ["ca.crt", "ca.key"]
        );
        assert!(!old.join("lan.key").exists() && !old.join("lan-ca.key").exists());

        let (root, lan) = (ca.lan_root_when(true).unwrap(), ca.lan(&["home.arpa".into()]).unwrap());
        let (node, _) = ca.issue("alpha").unwrap();
        let kept = ca.kept().unwrap();
        assert_eq!(kept.files().map(|(name, _)| name).collect::<Vec<_>>(), FILES);
        let (id, ends) = kept.check().unwrap();
        assert_eq!(id, fingerprint(&ca.cert).unwrap());
        assert!(ends > kith_api::store::now() + 18 * 365 * 86_400);

        let dir = new.join("pki");
        let (me, again) = kept.found(&dir, "omega", None).unwrap();
        assert_eq!((fingerprint(&me.ca).unwrap(), &me.name), (id, &"omega".to_string()));
        assert_eq!(again.lan_root_when(true).unwrap().cert, root.cert);
        assert_eq!(again.lan(&["home.arpa".into()]).unwrap().cert, lan.cert);
        // Both ways: what the old CA signed is good for the new one's node, and the reverse.
        let good = |ca: &str, cert: &str| {
            let der = certs(cert).unwrap().remove(0);
            let verifier = WebPkiClientVerifier::builder_with_provider(roots(ca).unwrap(), provider())
                .build()
                .unwrap();
            verifier.verify_client_cert(&der, &[], UnixTime::now()).is_ok()
        };
        assert!(good(&me.ca, &node) && good(&ca.cert, &me.cert));
        let (loaded, held) = load(&dir).unwrap().unwrap();
        assert!(loaded.name == "omega" && held.is_some());
        use std::os::unix::fs::PermissionsExt;
        for file in std::fs::read_dir(&dir).unwrap() {
            assert_eq!(file.unwrap().metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Never over an identity, whole or cut short.
        assert!(kept.found(&dir, "omega", None).is_err());
        std::fs::remove_file(dir.join("node.crt")).unwrap();
        assert!(
            kept.found(&dir, "omega", None)
                .is_err_and(|why| why.contains("not empty"))
        );
    }

    #[test]
    fn a_ca_with_a_key_that_is_not_its_certificates_is_refused() {
        let dir = Scratch::new("kith-ca-kept");
        let ca = Ca::create().unwrap().keep_in(&dir);
        ca.lan_root_when(true).unwrap();
        ca.lan(&[]).unwrap();
        let kept = ca.kept().unwrap();
        for file in ["ca.key", "lan.key", "lan-ca.key"] {
            let other = KeyPair::generate().unwrap().serialize_pem();
            let swapped = |name: &str, text: &str| Some(if name == file { other.clone() } else { text.into() });
            assert!(with(&kept, swapped).check().is_err(), "{file}");
            assert!(
                with(&kept, |name, text| (name != file).then(|| text.into()))
                    .check()
                    .is_err(),
                "{file}"
            );
            assert!(
                with(&kept, |name, text| Some(if name == file { "x" } else { text }.into()))
                    .check()
                    .is_err(),
                "{file}"
            );
        }
        for file in ["ca.crt", "lan.crt", "lan-ca.crt", LAN_DOMAINS] {
            assert!(
                with(&kept, |name, text| (name != file).then(|| text.into()))
                    .check()
                    .is_err(),
                "{file}"
            );
        }
        let new = Scratch::new("kith-ca-back");
        let bad = with(&kept, |name, text| (name != "ca.key").then(|| text.into()));
        assert!(bad.found(&new, "omega", None).is_err());
        assert!(
            std::fs::read_dir(&*new).unwrap().next().is_none(),
            "refused before a write"
        );
        // As it is taken: a root of which one file is gone is refused, and a LAN CA whose certificate was
        // not made yet goes as its key, from which it is made again.
        std::fs::remove_file(dir.join("lan-ca.domains")).unwrap();
        let kept = ca.kept().unwrap();
        assert!(kept.get("lan-ca.key").is_some() && kept.get("lan-ca.crt").is_none());
        let (_, again) = kept.found(&new, "omega", None).unwrap();
        assert!(again.lan(&[]).is_ok());
        std::fs::remove_file(dir.join("lan.crt")).unwrap();
        assert!(ca.kept().is_err_and(|why| why.contains("lan.key")));
    }

    #[test]
    fn a_copy_has_each_file_once_and_in_its_order() {
        let mut kept = Kept::default();
        let text = || Zeroizing::new("x".to_string());
        kept.add("ca.crt", text()).unwrap();
        for wrong in ["ca.crt", "node.key", "../ca.key", ""] {
            assert!(kept.add(wrong, text()).is_err(), "{wrong}");
        }
        kept.add("lan.crt", text()).unwrap();
        assert!(kept.add("ca.key", text()).is_err());
        assert!(kept.check().is_err());
    }
}
