//! The LAN CA (T-1213): a root of its own, held beside the cluster CA's key, that may vouch
//! for `NAME.kith.local` and for nothing else. A Service that opts in (`spec.lan`) is shown
//! on the LAN under that name, and a browser or `curl --cacert` that trusts this root (and
//! only this one: the cluster CA is not given out) checks HTTPS against it.
//!
//! The limit is in the certificate, not in who holds the key: a name constraint (permitted
//! DNS `.kith.local`, with the dot: `webkith.local` is outside it) that a verifier enforces
//! for any leaf the key signs, so a root one machine trusts for the LAN cannot be used to
//! impersonate `example.com` to it.

use super::*;
use rcgen::{GeneralSubtree, NameConstraints};

/// Every LAN name ends in this, after one label.
pub const SUFFIX: &str = kith_api::kinds::LAN_SUFFIX;
/// How long a leaf lasts: it is made again in its last third (`ingress::fresh`).
const LEAF_LIFE: Duration = Duration::from_secs(90 * 86_400);

/// The root's parameters. Rebuilt for every signing, as the cluster CA's are: the certificate
/// kept is the first one made, and what a leaf needs of its issuer is the name and the key.
fn root_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, "kith LAN CA");
    // No CA below it: a leaf only.
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName(SUFFIX.into())],
        excluded_subtrees: vec![],
    });
    params.not_after = rcgen::date_time_ymd(year_in(5), 1, 1);
    params
}

/// The LAN root: its key, and its certificate (PEM) as a client is given it to trust.
pub struct Lan {
    key: KeyPair,
    pub cert: String,
}

impl Lan {
    pub fn create() -> Fallible<Lan> {
        let key = tls("making the LAN CA key", KeyPair::generate())?;
        let cert = tls("making the LAN CA certificate", root_params().self_signed(&key))?.pem();
        Ok(Lan { key, cert })
    }

    pub(super) fn read(key: &str, cert: String) -> Fallible<Lan> {
        ca_cert(&cert)?;
        Ok(Lan {
            key: tls("reading the LAN CA key", KeyPair::from_pem(key))?,
            cert,
        })
    }

    pub(super) fn key_pem(&self) -> String {
        self.key.serialize_pem()
    }

    /// A key pair and certificate for `LABEL.kith.local`, as (certificate, key). One label:
    /// what is not one is refused here as well as by the verifier.
    pub fn issue(&self, label: &str) -> Fallible<(String, String)> {
        valid_name(label)?;
        self.sign(vec![format!("{label}{SUFFIX}")])
    }

    /// Whatever `names`, which the root's constraint is for a verifier to refuse (a test's).
    fn sign(&self, names: Vec<String>) -> Fallible<(String, String)> {
        let mut params = tls("naming the certificate", CertificateParams::new(names))?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        // A minute before, for a client's clock a little behind.
        params.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now.saturating_sub(60));
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now) + LEAF_LIFE;
        let key = tls("making the key", KeyPair::generate())?;
        let issuer = Issuer::new(root_params(), &self.key);
        let cert = tls("signing the certificate", params.signed_by(&key, &issuer))?;
        Ok((cert.pem(), key.serialize_pem()))
    }
}

/// A client that trusts `root` and nothing else, with the name checked as a browser does (a test's).
#[cfg(test)]
pub fn trusting(root: &str) -> ClientConfig {
    let verifier = WebPkiServerVerifier::builder_with_provider(roots(root).unwrap(), provider());
    let builder = ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions();
    let builder = builder.unwrap().dangerous();
    builder
        .with_custom_certificate_verifier(verifier.build().unwrap())
        .with_no_client_auth()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a client that trusts `root` says to `leaf` offered for `name`.
    fn verified(root: &str, leaf: &str, name: &str) -> bool {
        let verifier = WebPkiServerVerifier::builder_with_provider(roots(root).unwrap(), provider());
        let name = ServerName::try_from(name.to_string()).unwrap();
        let leaf = certs(leaf).unwrap().remove(0);
        let verifier = verifier.build().unwrap();
        verifier
            .verify_server_cert(&leaf, &[], &name, &[], UnixTime::now())
            .is_ok()
    }

    #[test]
    fn a_leaf_for_a_lan_name_verifies_under_the_lan_root() {
        let lan = Lan::create().unwrap();
        let (leaf, key) = lan.issue("web").unwrap();
        assert!(verified(&lan.cert, &leaf, "web.kith.local"));
        // Its own name only, and a root the cluster's CA is not.
        assert!(!verified(&lan.cert, &leaf, "other.kith.local"));
        assert!(!verified(&Ca::create().unwrap().cert, &leaf, "web.kith.local"));
        assert!(!verified(&Lan::create().unwrap().cert, &leaf, "web.kith.local"));
        // As an ingress shows it: for the host, with its key.
        certified(&leaf, &key, "web.kith.local").unwrap();
    }

    #[test]
    fn the_lan_root_is_refused_for_any_name_outside_kith_local() {
        let lan = Lan::create().unwrap();
        // (Signed by the key anyway: it is the verifier's constraint that refuses, not issue.)
        for name in [
            "example.com",
            "webkith.local",
            "kith.local.example.com",
            "web.kith.localx",
        ] {
            let (leaf, _) = lan.sign(vec![name.into()]).unwrap();
            assert!(!verified(&lan.cert, &leaf, name), "{name}");
        }
        // One name in range does not carry another along.
        let (both, _) = lan.sign(vec!["web.kith.local".into(), "example.com".into()]).unwrap();
        assert!(!verified(&lan.cert, &both, "web.kith.local"));
        assert!(!verified(&lan.cert, &both, "example.com"));
        // The constraint is the suffix; that a LAN name is one label is `issue`'s.
        for label in ["", "A", "a.b", "web.kith.local", "-x", "example.com"] {
            assert!(lan.issue(label).is_err(), "{label}");
        }
    }

    #[test]
    fn the_lan_root_is_kept_with_the_ca_key_and_made_for_a_directory_that_has_none() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kithd-lan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ca = Ca::create().unwrap();
        let (cert, key) = ca.issue("alpha").unwrap();
        let me = Identity {
            name: "alpha".into(),
            ca: ca.cert.clone(),
            cert,
            key,
        };
        save(&dir, &me, Some(&ca)).unwrap();
        let mode = std::fs::metadata(dir.join("lan.key")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let loaded = load(&dir).unwrap().unwrap().1.unwrap();
        // The same root, and its reloaded key still signs for it.
        assert_eq!(loaded.lan.cert, ca.lan.cert);
        let (leaf, _) = loaded.lan.issue("web").unwrap();
        assert!(verified(&ca.lan.cert, &leaf, "web.kith.local"));

        // A node from before the LAN CA: its first load makes one and the second finds it.
        std::fs::remove_file(dir.join("lan.key")).unwrap();
        std::fs::remove_file(dir.join("lan.crt")).unwrap();
        let first = load(&dir).unwrap().unwrap().1.unwrap();
        let second = load(&dir).unwrap().unwrap().1.unwrap();
        assert_eq!(first.lan.cert, second.lan.cert);
        assert_ne!(first.lan.cert, ca.lan.cert);
        let mode = std::fs::metadata(dir.join("lan.key")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // A node that holds no CA key has no LAN root either.
        std::fs::remove_file(dir.join("ca.key")).unwrap();
        assert!(load(&dir).unwrap().unwrap().1.is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
