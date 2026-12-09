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
use kith_api::kinds::LAN_SUFFIX;
#[cfg(test)]
use rcgen::SanType;
use rcgen::{CidrSubnet, GeneralSubtree, NameConstraints};

/// How long a leaf lasts: it is made again in its last third (`ingress::fresh`).
const LEAF_LIFE: Duration = Duration::from_secs(90 * 86_400);

/// The root's parameters. Rebuilt for every signing, as the cluster CA's are: the certificate
/// kept is the first one made, and what a leaf needs of its issuer is the name and the key.
fn root_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    // Not the name of `Ca::lan`'s root (`expose.issuer: cluster`): a device that trusts both
    // must tell them apart, and each is trusted for its own names only.
    // (Not `Ca::lan`'s root either, with `.kith.local` added to its constraints: `kith ca export`
    // hands that root to clients for the LAN domains, and widening it would widen what they
    // already trust. The brief's choice 1: one more root, for this one zone.)
    params
        .distinguished_name
        .push(DnType::CommonName, "kith LAN root for .kith.local");
    // No CA below it: a leaf only.
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    // What a name constraint says is per kind of name (RFC 5280): DNS names are for the suffix
    // alone; every IP address is excluded (an IP SAN would otherwise be unconstrained); e-mail
    // addresses are permitted at one host that is no one's (`.invalid`, RFC 2606), which is none.
    // (rcgen has no URI subtree: a URI is no name a TLS client matches a server against.)
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![
            GeneralSubtree::DnsName(LAN_SUFFIX.into()),
            GeneralSubtree::Rfc822Name("kith-lan.invalid".into()),
        ],
        excluded_subtrees: vec![
            GeneralSubtree::IpAddress(CidrSubnet::V4([0; 4], [0; 4])),
            GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])),
        ],
    });
    params.not_after = rcgen::date_time_ymd(year_in(5), 1, 1);
    params
}

/// The LAN root: its key, its certificate (PEM) as a client is given it to trust, and when
/// that certificate ends (seconds since 1970).
pub struct Lan {
    key: KeyPair,
    pub cert: String,
    until: u64,
}

/// A root with this much left is said to be near its end in the log, at each start.
const NEAR_END: Duration = Duration::from_secs(180 * 86_400);

impl Lan {
    pub fn create() -> Fallible<Lan> {
        Lan::made(root_params())
    }

    fn made(params: CertificateParams) -> Fallible<Lan> {
        let key = tls("making the LAN CA key", KeyPair::generate())?;
        let cert = tls("making the LAN CA certificate", params.self_signed(&key))?.pem();
        Lan::read(&key.serialize_pem(), cert)
    }

    pub(super) fn read(key: &str, cert: String) -> Fallible<Lan> {
        let der = ca_cert(&cert)?;
        let (_, until) = crate::ingress::validity(&der).ok_or("the LAN CA's certificate has no validity")?;
        let lan = Lan {
            key: tls("reading the LAN CA key", KeyPair::from_pem(key))?,
            cert,
            until,
        };
        let left = lan.until.saturating_sub(kith_api::store::now());
        if left < NEAR_END.as_secs() {
            // (Leaves are not made past it, `issue`; the root is made again by removing `lan.key` and
            // `lan.crt` and restarting, and every client then trusts the new one.)
            eprintln!(
                "kithd: the LAN CA's certificate ends in {} days: a new root is needed, and every client that trusts it must be given it again",
                left / 86_400
            );
        }
        Ok(lan)
    }

    pub(super) fn key_pem(&self) -> String {
        self.key.serialize_pem()
    }

    /// A key pair and certificate for `LABEL.kith.local`, as (certificate, key). One label:
    /// what is not one is refused here as well as by the verifier.
    pub fn issue(&self, label: &str) -> Fallible<(String, String)> {
        valid_name(label)?;
        let ends = kith_api::store::now() + LEAF_LIFE.as_secs();
        if ends > self.until {
            return Err("the LAN CA's certificate ends before a new leaf would: make a new LAN root".into());
        }
        self.sign(vec![format!("{label}{LAN_SUFFIX}")])
    }

    /// Whatever `names`, which the root's constraint is for a verifier to refuse (a test's).
    fn sign(&self, names: Vec<String>) -> Fallible<(String, String)> {
        let params = tls("naming the certificate", CertificateParams::new(names))?;
        self.sign_params(params)
    }

    /// Whatever subject alternative names, as `sign` (a test's: an address, an e-mail).
    #[cfg(test)]
    fn sign_sans(&self, sans: Vec<SanType>) -> Fallible<(String, String)> {
        let mut params = CertificateParams::default();
        params.subject_alt_names = sans;
        self.sign_params(params)
    }

    fn sign_params(&self, mut params: CertificateParams) -> Fallible<(String, String)> {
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

impl Ca {
    /// The LAN root (`.kith.local`), kept beside the CA key as `lan.key` and `lan.crt`: read back
    /// by a restart, so the root every client trusts does not change under it. Made on first use;
    /// a key with no certificate, or the reverse, is an error (a new key made over one would end
    /// the root every client trusts). Without a directory it lives as long as this `Ca` does.
    pub fn lan_root(&self) -> Fallible<Arc<Lan>> {
        let mut held = self.root.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(root) = held.as_ref() {
            return Ok(root.clone());
        }
        let read = |file: &str| read_optional(self.dir.as_deref(), file);
        let root = match (read("lan.key")?, read("lan.crt")?) {
            (Some(key), Some(cert)) => Lan::read(&key, cert)?,
            (None, None) => {
                let made = Lan::create()?;
                if let Some(dir) = &self.dir {
                    // (The key first: a certificate with no key beside it is the one that is refused.
                    // Each whole, so a crash mid-write leaves no half of either.)
                    let put = |file: &str, text: &str| {
                        write_whole(&dir.join(file), text.as_bytes()).map_err(|e| format!("writing {file}: {e}"))
                    };
                    put("lan.key", &made.key_pem())?;
                    put("lan.crt", &made.cert)?;
                }
                made
            }
            _ => {
                return Err(
                    "the LAN root's key and certificate are not both there: remove the one left to make a root".into(),
                );
            }
        };
        let root = Arc::new(root);
        *held = Some(root.clone());
        Ok(root)
    }
}

/// Whether a client that trusts `root` alone accepts `chain`'s leaf for `name` now: the check a
/// held LAN certificate must pass before it is kept, under the root that is held now.
pub fn verified_under(root: &str, chain: &str, name: &str) -> bool {
    let (Ok(roots), Ok(leaf), Ok(name)) = (
        roots(root),
        certs(chain).map(|chain| chain.into_iter().next()),
        ServerName::try_from(name.to_string()),
    ) else {
        return false;
    };
    let Some(leaf) = leaf else { return false };
    let Ok(verifier) = WebPkiServerVerifier::builder_with_provider(roots, provider()).build() else {
        return false;
    };
    verifier
        .verify_server_cert(&leaf, &[], &name, &[], UnixTime::now())
        .is_ok()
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

    #[test]
    fn a_leaf_for_a_lan_name_verifies_under_the_lan_root() {
        let lan = Lan::create().unwrap();
        let (leaf, key) = lan.issue("web").unwrap();
        assert!(verified_under(&lan.cert, &leaf, "web.kith.local"));
        // Its own name only, and a root the cluster's CA is not.
        assert!(!verified_under(&lan.cert, &leaf, "other.kith.local"));
        assert!(!verified_under(&Ca::create().unwrap().cert, &leaf, "web.kith.local"));
        assert!(!verified_under(&Lan::create().unwrap().cert, &leaf, "web.kith.local"));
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
            assert!(!verified_under(&lan.cert, &leaf, name), "{name}");
        }
        // An address is no name under .kith.local: the root vouches for none, whichever way it
        // is offered (a name constraint on DNS names alone leaves IP SANs free, RFC 5280).
        for ip in ["192.168.1.10", "10.0.0.1", "127.0.0.1", "fd00::1", "2001:db8::1"] {
            let addr: std::net::IpAddr = ip.parse().unwrap();
            let (leaf, _) = lan.sign_sans(vec![SanType::IpAddress(addr)]).unwrap();
            assert!(!verified_under(&lan.cert, &leaf, ip), "{ip}");
            // Nor does an address beside a good name pass for the leaf as a whole.
            let both = vec![
                SanType::DnsName("web.kith.local".try_into().unwrap()),
                SanType::IpAddress(addr),
            ];
            let (leaf, _) = lan.sign_sans(both).unwrap();
            assert!(
                !verified_under(&lan.cert, &leaf, "web.kith.local"),
                "{ip} beside a name"
            );
        }
        // E-mail and URI SANs are not tested here: webpki (rustls' verifier) takes no server
        // name from them and ignores them, so it cannot refuse a leaf for one; the root permits
        // only a reserved e-mail domain, which a verifier that does check them (OpenSSL) enforces.
        // One name in range does not carry another along.
        let (both, _) = lan.sign(vec!["web.kith.local".into(), "example.com".into()]).unwrap();
        assert!(!verified_under(&lan.cert, &both, "web.kith.local"));
        assert!(!verified_under(&lan.cert, &both, "example.com"));
        // The constraint is the suffix; that a LAN name is one label is `issue`'s.
        for label in ["", "A", "a.b", "web.kith.local", "-x", "example.com"] {
            assert!(lan.issue(label).is_err(), "{label}");
        }
    }

    /// No leaf is made that would outlive the root, however the root came by (made, or read back).
    #[test]
    fn a_root_near_its_end_makes_no_leaf_that_would_outlive_it() {
        let soon = root_params_ending(SystemTime::now() + Duration::from_secs(30 * 86_400));
        let lan = Lan::made(soon).unwrap();
        let err = lan.issue("web").unwrap_err();
        assert!(err.contains("ends before"), "{err}");
        let again = Lan::read(&lan.key.serialize_pem(), lan.cert.clone()).unwrap();
        assert!(again.issue("web").is_err());
        // A root with years left is as it was; a leaf may end only as the root does at most.
        let far = Lan::create().unwrap();
        let (leaf, _) = far.issue("web").unwrap();
        let (_, leaf_ends) = crate::ingress::validity(&certs(&leaf).unwrap().remove(0)).unwrap();
        assert!(leaf_ends <= far.until);
    }

    fn root_params_ending(at: SystemTime) -> CertificateParams {
        let mut params = root_params();
        let secs = at.duration_since(UNIX_EPOCH).unwrap().as_secs();
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(secs);
        params
    }

    #[test]
    fn the_lan_root_is_kept_beside_the_ca_key_and_read_back_by_a_restart() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("kithd-lan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ca = Ca::create().unwrap().keep_in(&dir);
        let first = ca.lan_root().unwrap();
        let mode = std::fs::metadata(dir.join("lan.key")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // A restart (a Ca over the same directory) has the same root, and its key still signs for it.
        let restarted = Ca::create().unwrap().keep_in(&dir);
        let second = restarted.lan_root().unwrap();
        assert_eq!(first.cert, second.cert);
        let (leaf, _) = second.issue("web").unwrap();
        assert!(verified_under(&first.cert, &leaf, "web.kith.local"));
        // Not the cluster's root, which vouches for no .kith.local name.
        assert!(!verified_under(&ca.cert, &leaf, "web.kith.local"));
        // A key with no certificate beside it is refused, and the key is not made again over.
        std::fs::remove_file(dir.join("lan.crt")).unwrap();
        let partial = Ca::create().unwrap().keep_in(&dir);
        assert!(partial.lan_root().is_err());
        assert!(dir.join("lan.key").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
