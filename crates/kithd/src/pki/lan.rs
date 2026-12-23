//! The mDNS CA (T-1213): a root of its own, held beside the cluster CA's key, that may vouch
//! for `NAME.kith.local` and for nothing else. A Service that opts in (`spec.lan`) is shown
//! on the LAN under that name, and a browser or `curl --cacert` that trusts this root (and
//! only this one: the cluster CA is not given out) checks HTTPS against it.
//!
//! The limit is in the certificate, not in who holds the key: a name constraint (permitted
//! DNS `.kith.local`, with the dot: `webkith.local` is outside it) that a verifier enforces
//! for any leaf the key signs, so a root one machine trusts for the LAN cannot be used to
//! impersonate `example.com` to it.

use super::*;
use crate::ingress::element;
use kith_api::kinds::LAN_SUFFIX;
#[cfg(test)]
use rcgen::SanType;
use rcgen::{CidrSubnet, GeneralSubtree, NameConstraints};

/// How long a leaf lasts: it is made again in its last third (`ingress::fresh`). Short, so that a
/// copy of its key outlives its name by at most this (T-1706).
const LEAF_LIFE: Duration = Duration::from_secs(30 * 86_400);

/// The common name of the LAN root: the issuer of every leaf it signs (`issued_under_lan_root`).
pub const LAN_ROOT_CN: &str = "kith LAN root for .kith.local";

/// The root's parameters. Rebuilt for every signing, as the cluster CA's are: the certificate
/// kept is the first one made, and what a leaf needs of its issuer is the name and the key.
fn root_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    // A device can trust both roots. Give the mDNS root a distinct name and key
    // so that importing it never expands the configured LAN domains.
    params.distinguished_name.push(DnType::CommonName, LAN_ROOT_CN);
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
        let key = tls("making the mDNS CA key", KeyPair::generate())?;
        let cert = tls("making the mDNS CA certificate", params.self_signed(&key))?.pem();
        Lan::read(&key.serialize_pem(), cert)
    }

    pub(super) fn read(key: &str, cert: String) -> Fallible<Lan> {
        let der = ca_cert(&cert)?;
        let (_, until) = crate::ingress::validity(&der).ok_or("the mDNS CA's certificate has no validity")?;
        let lan = Lan {
            key: tls("reading the mDNS CA key", KeyPair::from_pem(key))?,
            cert,
            until,
        };
        let left = lan.until.saturating_sub(kith_api::store::now());
        if left < NEAR_END.as_secs() {
            // (Leaves are not made past it, `issue`. The root is made again on a start with the clock confirmed:
            // where kithd keeps the clock, a time server must be named (kith.ntp or spec.ntp); otherwise the
            // owner moves `lan.key` and `lan.crt` away. Every client then trusts the new one.)
            eprintln!(
                "kithd: the mDNS CA's certificate ends in {} days: a new root is made once the clock is confirmed (name a time server, kith.ntp or spec.ntp, where kithd keeps the clock; otherwise move lan.key and lan.crt away by hand), and every client that trusts it must be given it again",
                left / 86_400
            );
        }
        Ok(lan)
    }

    /// Whether the root ends within [`NEAR_END`] from now.
    pub fn near_end(&self) -> bool {
        self.until.saturating_sub(kith_api::store::now()) < NEAR_END.as_secs()
    }

    /// Whether the root can still cover a new leaf: one that would end at the latest when it does.
    fn covers_leaf(&self) -> bool {
        self.until >= kith_api::store::now() + LEAF_LIFE.as_secs()
    }

    /// Whether the key is the certificate's: the public key in the certificate is this key's. The
    /// keys are compared, not a leaf signed and checked now, so no clock (a step between the two)
    /// can make it false.
    fn key_matches(&self) -> bool {
        certs(&self.cert)
            .ok()
            .and_then(|list| list.into_iter().next())
            .and_then(|cert| parts(cert.as_ref()).map(|(_, _, key)| key == self.key.public_key_raw()))
            .unwrap_or(false)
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
            return Err("the mDNS CA's certificate ends before a new leaf would: a new LAN root is made once this node's clock is confirmed (a time server named: kith.ntp or spec.ntp); otherwise move lan.key and lan.crt away by hand".into());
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
        // For a client's clock that is behind.
        params.not_before = rcgen::date_time_ymd(1970, 1, 1) + super::begins(now, super::early(LEAF_LIFE));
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
        self.lan_root_when(crate::clock::confirmed())
    }

    /// [`Ca::lan_root`], where `confirmed` says this node's clock is the time: only then is a root
    /// replaced. A clock that is not confirmed (it may read years ahead, and a root made then would
    /// end) keeps the root held, and leaves are not made under one that cannot cover them (`issue`).
    pub fn lan_root_when(&self, confirmed: bool) -> Fallible<Arc<Lan>> {
        let mut held = self.root.lock().unwrap_or_else(|e| e.into_inner());
        // (A root that can no longer cover a new leaf is made again, here as at a start: `covers_leaf`.)
        if let Some(root) = held.as_ref().filter(|root| root.covers_leaf()) {
            return Ok(root.clone());
        }
        let read = |file: &str| read_optional(self.dir.as_deref(), file);
        let root = match (read("lan.key")?, read("lan.crt")?) {
            (Some(key), Some(cert)) => {
                let lan = Lan::read(&key, cert.clone())?;
                match (lan.key_matches(), lan.covers_leaf() || !confirmed) {
                    // (The pair in use, kept while it can cover a leaf or the clock is not confirmed.)
                    (true, true) => lan,
                    (true, false) => {
                        eprintln!(
                            "kithd: the mDNS CA's root cannot cover a new leaf: a new root is made, and every client that trusts the old one must be given the new one"
                        );
                        self.made_root(Some((key.as_str(), cert.as_str())))?
                    }
                    // (A key that is not its certificate's heals only where a replacement was cut short between its
                    // two writes: that leaves the certificate in use equal to the one kept as `.old` (`keep_pair`
                    // writes it before any key). Any other mismatch is the owner's to settle: refused, the key left
                    // as it is. A completed replacement leaves `.old` as the older root, which is not equal.)
                    (false, _) => {
                        let cut_short = self
                            .dir
                            .as_deref()
                            .map(|dir| read_optional(Some(dir), "lan.crt.old"))
                            .transpose()?
                            .flatten()
                            .is_some_and(|old| old.trim() == cert.trim());
                        if !cut_short {
                            return Err(MISMATCHED.into());
                        }
                        if !confirmed {
                            return Err(UNCONFIRMED.into());
                        }
                        eprintln!(
                            "kithd: the mDNS CA's key is not its certificate's (a replacement was cut short): a new root is made, and every client that trusts the old one must be given the new one"
                        );
                        self.made_root(None)?
                    }
                }
            }
            // (No root yet: one is made whatever the clock says; there is nothing to lose.)
            (None, None) => self.made_root(None)?,
            // (One file of the two is refused, whether or not `.old` is there: no write of a replacement leaves
            // one file missing, and the one left may be the owner's key.)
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

    /// A new root, kept in the directory. Where `replacing` is the pair in use and it is a working one, that
    /// pair is kept first (`keep_pair`). Then the key and the certificate are written, each whole: so a
    /// replacement cut anywhere heals at the next start. Its pair in use is then the old one (replaced
    /// again, `.old` still whole), a key with the old certificate beside it (replaced again, the same), or the
    /// new pair.
    fn made_root(&self, replacing: Option<(&str, &str)>) -> Fallible<Lan> {
        let made = Lan::create()?;
        if let Some(dir) = &self.dir {
            match replacing {
                Some((key, cert)) => keep_pair(dir, key, cert)?,
                // (A key written over with nothing kept of its root is kept beside it first, whole.)
                None => {
                    if let Some(key) = read_optional(Some(dir), "lan.key")? {
                        // (A name with the time, and a number when that is taken: a heal cut short twice keeps both.)
                        let stray = (0_u32..)
                            .map(|n| dir.join(format!("lan.key.stray-{}-{n}", kith_api::store::now())))
                            .find(|path| !path.exists())
                            .expect("a name not taken");
                        write_whole(&stray, key.as_bytes())
                            .map_err(|e| format!("keeping lan.key beside its replacement: {e}"))?;
                    }
                }
            }
            let put = |file: &str, text: &str| {
                write_whole(&dir.join(file), text.as_bytes()).map_err(|e| format!("writing {file}: {e}"))
            };
            put("lan.key", &made.key_pem())?;
            put("lan.crt", &made.cert)?;
        }
        Ok(made)
    }

    /// The roots this node held: the one in use, the one it replaced last (`lan.crt.old`) and each one
    /// replaced before (`lan.history`). A leaf one of them signed is still this node's to take away after
    /// the root changed (`signed_by`).
    pub fn held_roots(&self) -> Vec<String> {
        let held = self.root.lock().unwrap_or_else(|e| e.into_inner());
        let mut roots: Vec<String> = held.as_ref().map(|root| root.cert.clone()).into_iter().collect();
        if let Ok(Some(old)) = read_optional(self.dir.as_deref(), "lan.crt.old") {
            roots.push(old);
        }
        if let Ok(Some(history)) = read_optional(self.dir.as_deref(), "lan.history") {
            // (Each certificate of it, as a PEM of its own.)
            roots.extend(
                history
                    .split_inclusive("-----END CERTIFICATE-----")
                    .map(|pem| pem.trim().to_string())
                    .filter(|pem| !pem.is_empty()),
            );
        }
        roots
    }
}

/// What a start that may not replace the root says (where the clock is not confirmed): the owner's way out.
const UNCONFIRMED: &str = "the mDNS CA's root cannot be replaced: this node's clock is not confirmed. Where kithd keeps the clock, name a time server (kith.ntp on the kernel command line, or spec.ntp in the Cluster) so the clock is set from it; otherwise move lan.key and lan.crt out of the CA directory to make a new root";

/// What a start says of a key that is not its certificate's, and no replacement was cut short to leave it so.
const MISMATCHED: &str = "the mDNS CA's key is not its certificate's, and no replacement was cut short to leave it so: the key is left as it is; move lan.key and lan.crt away by hand to make a new root";

/// Keeps the pair in use before it is replaced: its certificate in `lan.history` (every root replaced, for
/// `held_roots`), then `lan.crt.old` and `lan.key.old` (the last pair, for a return by hand). Each file is
/// whole and synced; run again after a cut, it keeps the same.
fn keep_pair(dir: &std::path::Path, key: &str, cert: &str) -> Fallible<()> {
    let put = |file: &str, text: &str| {
        write_whole(&dir.join(file), text.as_bytes()).map_err(|e| format!("keeping {file}: {e}"))
    };
    // (A history that cannot be read (damaged on disk, not UTF-8) is moved aside and started anew: it only says
    // which released leaves are this node's to take away, and must not stop a new root.)
    let mut history = match read_optional(Some(dir), "lan.history") {
        Ok(text) => text.unwrap_or_default(),
        Err(e) => {
            let aside = dir.join(format!("lan.history.damaged-{}", kith_api::store::now()));
            match std::fs::rename(dir.join("lan.history"), &aside) {
                Ok(()) => eprintln!(
                    "kithd: the mDNS CA's history cannot be read ({e}): moved to {}",
                    aside.display()
                ),
                Err(r) => {
                    eprintln!("kithd: the mDNS CA's history cannot be read ({e}) nor moved aside ({r}): replaced")
                }
            }
            String::new()
        }
    };
    if !history.contains(cert.trim()) {
        history.push_str(cert.trim());
        history.push('\n');
        put("lan.history", &history)?;
    }
    put("lan.crt.old", cert)?;
    put("lan.key.old", key)
}

/// The parts of the certificate `der` a check needs, from its DER: the TBS as it was signed (with its
/// header), the signature over it, and the public key point of its SubjectPublicKeyInfo.
fn parts(der: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let (tag, cert, _) = element(der)?;
    let (tag_tbs, tbs, after_tbs) = element(cert)?;
    if tag != 0x30 || tag_tbs != 0x30 {
        return None;
    }
    let tbs_der = &cert[..cert.len() - after_tbs.len()];
    // (The signature algorithm, then the signature: a BIT STRING with no unused bits.)
    let (_, _, after_alg) = element(after_tbs)?;
    let (tag_sig, bits, _) = element(after_alg)?;
    if tag_sig != 0x03 || bits.first() != Some(&0) {
        return None;
    }
    // The version (if it says), the serial, the signature's algorithm, the issuer, the validity and
    // the subject come before the key.
    let mut rest = tbs;
    if rest.first() == Some(&0xa0) {
        rest = element(rest)?.2;
    }
    for _ in 0..5 {
        rest = element(rest)?.2;
    }
    let (tag_spki, spki, _) = element(rest)?;
    let (_, _, after_key_alg) = element(spki)?;
    let (tag_key, key_bits, _) = element(after_key_alg)?;
    if tag_spki != 0x30 || tag_key != 0x03 || key_bits.first() != Some(&0) {
        return None;
    }
    Some((tbs_der, &bits[1..], &key_bits[1..]))
}

/// Whether the first certificate of `chain` was issued under the LAN root's name: the issuer of a leaf
/// this node's root signed (its name, not its signature: `signed_by` is the check of the signature).
pub fn issued_under_lan_root(chain: &str) -> bool {
    let Some(leaf) = certs(chain).ok().and_then(|list| list.into_iter().next()) else {
        return false;
    };
    let root = crate::ingress::common_name_der(LAN_ROOT_CN);
    crate::ingress::issuer_name(leaf.as_ref()).is_some_and(|issuer| issuer == root.as_slice())
}

/// Whether the first certificate of `chain` was signed by the key of `root`: the signature over its
/// TBS checked with the root's public key. No date is read: a leaf made under a root this node held
/// is still its own whatever the clock says now, and is taken away by it (`keep_lan`).
pub fn signed_by(chain: &str, root: &str) -> bool {
    let first = |pem: &str| certs(pem).ok().and_then(|list| list.into_iter().next());
    let (Some(leaf), Some(root)) = (first(chain), first(root)) else {
        return false;
    };
    let (Some((tbs, signature, _)), Some((_, _, key))) = (parts(leaf.as_ref()), parts(root.as_ref())) else {
        return false;
    };
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, key)
        .verify(tbs, signature)
        .is_ok()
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
        // (Less than a leaf's life is left: a leaf is 30 days, and a root that ends exactly then covers one.)
        let soon = root_params_ending(SystemTime::now() + Duration::from_secs(20 * 86_400));
        let lan = Lan::made(soon).unwrap();
        let err = lan.issue("web").unwrap_err();
        assert!(err.contains("ends before"), "{err}");
        let again = Lan::read(&lan.key.serialize_pem(), lan.cert.clone()).unwrap();
        assert!(again.issue("web").is_err());
        // A root with years left is as it was; a leaf may end only as the root does at most.
        let far = Lan::create().unwrap();
        let (leaf, _) = far.issue("web").unwrap();
        let (leaf_begins, leaf_ends) = crate::ingress::validity(&certs(&leaf).unwrap().remove(0)).unwrap();
        assert!(leaf_ends <= far.until);
        // (An hour before it is made.)
        assert_eq!(leaf_ends - leaf_begins, LEAF_LIFE.as_secs() + 3600);
    }

    fn root_params_ending(at: SystemTime) -> CertificateParams {
        let mut params = root_params();
        let secs = at.duration_since(UNIX_EPOCH).unwrap().as_secs();
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(secs);
        params
    }

    /// A leaf lasts 30 days: a copy of its key (the one a worker's disk may keep) outlives its name by
    /// at most that (T-1706).
    #[test]
    fn a_leaf_lasts_thirty_days() {
        let lan = Lan::create().unwrap();
        let (leaf, _) = lan.issue("web").unwrap();
        let (_, until) = crate::ingress::validity(&certs(&leaf).unwrap().remove(0)).unwrap();
        let thirty = kith_api::store::now() + 30 * 86_400;
        assert!(
            until.abs_diff(thirty) < 120,
            "a leaf ends {until}, not 30 days on ({thirty})"
        );
    }

    /// A root that cannot cover a new leaf is made again on start, and a root whose key is not its
    /// certificate's (a crash between the two writes) is too: the new root covers new leaves, and the next
    /// start keeps it (T-1351).
    #[test]
    fn a_root_that_cannot_cover_a_new_leaf_is_made_again_on_start() {
        let dir = crate::scratch::Scratch::new("kithd-lan-renew");
        drop(Ca::create().unwrap().keep_in(&dir));
        let soon = Lan::made(root_params_ending(SystemTime::now() + Duration::from_secs(20 * 86_400))).unwrap();
        std::fs::write(dir.join("lan.key"), soon.key_pem()).unwrap();
        std::fs::write(dir.join("lan.crt"), &soon.cert).unwrap();
        let root = Ca::create().unwrap().keep_in(&dir).lan_root_when(true).unwrap();
        assert_ne!(root.cert, soon.cert, "a root that cannot cover a leaf is made again");
        let (leaf, _) = root.issue("web").expect("the new root covers a new leaf");
        assert!(verified_under(&root.cert, &leaf, "web.kith.local"));
        let again = Ca::create().unwrap().keep_in(&dir).lan_root_when(true).unwrap();
        assert_eq!(again.cert, root.cert, "the next start keeps it");
        // A key that is another root's, beside this certificate.
        let other = Lan::create().unwrap();
        std::fs::write(dir.join("lan.key"), other.key_pem()).unwrap();
        std::fs::write(dir.join("lan.crt"), &root.cert).unwrap();
        // (Not a replacement cut short: `.old` is the root replaced before, not this certificate. Refused, and the
        // key by hand left as it is.)
        assert!(Ca::create().unwrap().keep_in(&dir).lan_root_when(true).is_err());
        assert_eq!(std::fs::read_to_string(dir.join("lan.key")).unwrap(), other.key_pem());
    }

    #[test]
    fn the_lan_root_is_kept_beside_the_ca_key_and_read_back_by_a_restart() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::scratch::Scratch::new("kithd-lan");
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
    }

    /// A root that cannot cover a leaf is replaced only where this node's clock is confirmed; the pair
    /// replaced is kept beside as `.old`. Unconfirmed, the root is kept as it is (audit: a clock far
    /// ahead replaced the root for good).
    #[test]
    fn a_root_is_not_replaced_while_the_clock_is_unconfirmed() {
        let dir = crate::scratch::Scratch::new("kithd-lan-clock");
        drop(Ca::create().unwrap().keep_in(&dir));
        let soon = Lan::made(root_params_ending(SystemTime::now() + Duration::from_secs(20 * 86_400))).unwrap();
        std::fs::write(dir.join("lan.key"), soon.key_pem()).unwrap();
        std::fs::write(dir.join("lan.crt"), &soon.cert).unwrap();
        let kept = Ca::create().unwrap().keep_in(&dir).lan_root_when(false).unwrap();
        assert_eq!(kept.cert, soon.cert, "an unconfirmed clock keeps the root");
        assert!(!dir.join("lan.crt.old").exists(), "nothing is replaced");
        let made = Ca::create().unwrap().keep_in(&dir).lan_root_when(true).unwrap();
        assert_ne!(made.cert, soon.cert, "a confirmed clock replaces it");
        assert_eq!(std::fs::read_to_string(dir.join("lan.crt.old")).unwrap(), soon.cert);
        assert_eq!(
            std::fs::read_to_string(dir.join("lan.key.old")).unwrap(),
            soon.key_pem()
        );
    }

    /// The key is its certificate's whatever the present time: a root that has ended still holds its own
    /// key, so a clock step cannot make it look like another's (audit).
    #[test]
    fn a_root_key_is_its_certificates_whatever_the_present_time() {
        let ended = Lan::made(root_params_ending(SystemTime::now() - Duration::from_secs(10 * 86_400))).unwrap();
        assert!(ended.key_matches());
        assert!(Lan::create().unwrap().key_matches());
    }

    /// A leaf is one a root this node held signed, whatever the dates now: the signature decides, so a
    /// released leaf is removed under the root that made it after that root has ended (audit).
    #[test]
    fn a_leaf_is_signed_by_the_root_that_made_it_whatever_the_date() {
        let root = Lan::made(root_params_ending(SystemTime::now() - Duration::from_secs(10 * 86_400))).unwrap();
        let (leaf, _) = root.sign(vec!["web.kith.local".into()]).unwrap();
        assert!(signed_by(&leaf, &root.cert), "its own root's leaf");
        let other = Lan::create().unwrap();
        assert!(!signed_by(&leaf, &other.cert), "another root's");
    }

    /// The directory a replacement cut short leaves, at `state` (0: the pair in use, nothing kept; 1: its
    /// history written; 2: and `lan.crt.old`; 3: and `lan.key.old`; 4: the new key written, not its
    /// certificate; 5: the certificate gone; 6: the key gone).
    fn cut_at(dir: &std::path::Path, soon: &Lan, fresh_key: &str, state: usize) {
        let put = |file: &str, text: &str| std::fs::write(dir.join(file), text).unwrap();
        put("lan.key", &soon.key_pem());
        put("lan.crt", &soon.cert);
        if state >= 1 {
            put("lan.history", &format!("{}\n", soon.cert.trim()));
        }
        if state >= 2 {
            put("lan.crt.old", &soon.cert);
        }
        if state >= 3 {
            put("lan.key.old", &soon.key_pem());
        }
        match state {
            4 => put("lan.key", fresh_key),
            5 => std::fs::remove_file(dir.join("lan.crt")).unwrap(),
            6 => std::fs::remove_file(dir.join("lan.key")).unwrap(),
            _ => {}
        }
    }

    /// A replacement cut short at any of its writes heals at the next start with the clock confirmed. From
    /// each state, an unconfirmed start writes nothing (it keeps the pair in use, or refuses where the
    /// pair is not whole); a confirmed one makes a root that covers a leaf, keeps the replaced root as
    /// `lan.crt.old` and in `held_roots`, and leaves its `.old` key alone.
    #[test]
    fn a_replacement_cut_short_heals_at_the_next_start_from_each_state() {
        let soon = Lan::made(root_params_ending(SystemTime::now() + Duration::from_secs(20 * 86_400))).unwrap();
        let fresh_key = Lan::create().unwrap().key_pem();
        for state in 0..=6 {
            let dir = crate::scratch::Scratch::new(&format!("kithd-lan-cut-{state}"));
            drop(Ca::create().unwrap().keep_in(&dir));
            cut_at(&dir, &soon, &fresh_key, state);
            let ca = Ca::create().unwrap().keep_in(&dir);
            let unconfirmed = ca.lan_root_when(false);
            match state {
                0..=3 => assert_eq!(
                    unconfirmed.unwrap().cert,
                    soon.cert,
                    "state {state}: the pair in use is kept"
                ),
                _ => assert!(
                    unconfirmed.is_err(),
                    "state {state}: no root is made on an unconfirmed clock"
                ),
            }
            if state >= 5 {
                // (A file missing is refused, `.old` or not: nothing is written over the one left.)
                let files = |dir: &std::path::Path| {
                    (
                        std::fs::read(dir.join("lan.key")).ok(),
                        std::fs::read(dir.join("lan.crt")).ok(),
                    )
                };
                let before = files(&dir);
                assert!(
                    ca.lan_root_when(true).is_err(),
                    "state {state}: one file missing is refused"
                );
                assert_eq!(
                    files(&dir),
                    before,
                    "state {state}: the files left are not written over"
                );
                continue;
            }
            let root = ca
                .lan_root_when(true)
                .unwrap_or_else(|e| panic!("state {state}: the start heals: {e}"));
            assert_ne!(
                root.cert.trim(),
                soon.cert.trim(),
                "state {state}: the root is replaced"
            );
            root.issue("web")
                .unwrap_or_else(|e| panic!("state {state}: the new root covers a leaf: {e}"));
            let held = ca.held_roots();
            assert!(
                held.iter().any(|kept| kept.trim() == soon.cert.trim()),
                "state {state}: the replaced root is still held"
            );
            assert_eq!(
                std::fs::read_to_string(dir.join("lan.crt.old")).unwrap().trim(),
                soon.cert.trim(),
                "state {state}: the replaced certificate is kept as lan.crt.old"
            );
            if state == 4 {
                // (The key a cut left in use is kept beside the new one before it is written over.)
                assert_eq!(
                    strays(&dir),
                    vec![fresh_key.to_string()],
                    "state {state}: the key written over is kept"
                );
            }
        }
    }

    /// The keys kept as strays in `dir` (`lan.key.stray-<time>-<n>`), by name.
    fn strays(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("lan.key.stray-"))
            .collect();
        names.sort();
        names
            .iter()
            .map(|name| std::fs::read_to_string(dir.join(name)).unwrap())
            .collect()
    }

    /// A heal cut short again keeps the stray key of the first heal: the second writes a name of its own
    /// (audit: a fixed name was written over).
    #[test]
    fn a_second_heal_keeps_the_first_stray_key() {
        let soon = Lan::made(root_params_ending(SystemTime::now() + Duration::from_secs(20 * 86_400))).unwrap();
        let (first, second) = (Lan::create().unwrap().key_pem(), Lan::create().unwrap().key_pem());
        let dir = crate::scratch::Scratch::new("kithd-lan-stray-twice");
        drop(Ca::create().unwrap().keep_in(&dir));
        cut_at(&dir, &soon, &first, 4);
        Ca::create().unwrap().keep_in(&dir).lan_root_when(true).unwrap();
        cut_at(&dir, &soon, &second, 4);
        Ca::create().unwrap().keep_in(&dir).lan_root_when(true).unwrap();
        let mut kept = strays(&dir);
        kept.sort();
        let mut both = vec![first, second];
        both.sort();
        assert_eq!(kept, both, "both keys heal kept");
    }

    /// After a completed replacement `lan.crt.old` stays: it proves nothing about a cut. With one file of
    /// the pair missing, the start refuses, `.old` or not, and writes over neither file.
    #[test]
    fn a_completed_replacements_old_root_does_not_let_a_missing_file_heal() {
        let dir = crate::scratch::Scratch::new("kithd-lan-missing-after-done");
        drop(Ca::create().unwrap().keep_in(&dir));
        let soon = Lan::made(root_params_ending(SystemTime::now() + Duration::from_secs(20 * 86_400))).unwrap();
        std::fs::write(dir.join("lan.key"), soon.key_pem()).unwrap();
        std::fs::write(dir.join("lan.crt"), &soon.cert).unwrap();
        Ca::create().unwrap().keep_in(&dir).lan_root_when(true).unwrap();
        assert!(
            dir.join("lan.crt.old").exists(),
            "a completed replacement keeps its old root"
        );
        let (key, crt) = (
            std::fs::read(dir.join("lan.key")).unwrap(),
            std::fs::read(dir.join("lan.crt")).unwrap(),
        );
        std::fs::remove_file(dir.join("lan.crt")).unwrap();
        assert!(Ca::create().unwrap().keep_in(&dir).lan_root_when(true).is_err());
        assert_eq!(
            std::fs::read(dir.join("lan.key")).unwrap(),
            key,
            "the key left is not written over"
        );
        std::fs::write(dir.join("lan.crt"), &crt).unwrap();
        std::fs::remove_file(dir.join("lan.key")).unwrap();
        assert!(Ca::create().unwrap().keep_in(&dir).lan_root_when(true).is_err());
        assert_eq!(
            std::fs::read(dir.join("lan.crt")).unwrap(),
            crt,
            "the certificate left is not written over"
        );
    }

    /// A key that is not its certificate's, where no replacement was cut short (the certificate in use is not
    /// the one kept as `.old`), is refused, and the key is left as it is: it may be the owner's (audit).
    #[test]
    fn a_mismatch_no_replacement_cut_short_leaves_is_refused_and_its_key_kept() {
        let dir = crate::scratch::Scratch::new("kithd-lan-mismatch-by-hand");
        drop(Ca::create().unwrap().keep_in(&dir));
        let older = Lan::create().unwrap();
        let working = Lan::create().unwrap();
        let by_hand = Lan::create().unwrap();
        std::fs::write(dir.join("lan.crt.old"), &older.cert).unwrap();
        std::fs::write(dir.join("lan.key"), by_hand.key_pem()).unwrap();
        std::fs::write(dir.join("lan.crt"), &working.cert).unwrap();
        let ca = Ca::create().unwrap().keep_in(&dir);
        assert!(ca.lan_root_when(true).is_err(), "refused: no replacement was cut short");
        assert_eq!(std::fs::read_to_string(dir.join("lan.key")).unwrap(), by_hand.key_pem());
        assert!(!dir.join("lan.key.stray").exists(), "nothing is written over it");
    }

    /// A history that cannot be read is moved aside, and the replacement goes on: it only says which released
    /// leaves are this node's, and must not stop a new root (audit).
    #[test]
    fn a_damaged_history_is_moved_aside_and_the_replacement_goes_on() {
        let dir = crate::scratch::Scratch::new("kithd-lan-damaged-history");
        drop(Ca::create().unwrap().keep_in(&dir));
        let soon = Lan::made(root_params_ending(SystemTime::now() + Duration::from_secs(20 * 86_400))).unwrap();
        std::fs::write(dir.join("lan.key"), soon.key_pem()).unwrap();
        std::fs::write(dir.join("lan.crt"), &soon.cert).unwrap();
        std::fs::write(dir.join("lan.history"), [0xff_u8, 0xfe, 0x00]).unwrap();
        let ca = Ca::create().unwrap().keep_in(&dir);
        let root = ca
            .lan_root_when(true)
            .expect("a damaged history does not stop the replacement");
        assert_ne!(root.cert.trim(), soon.cert.trim(), "the root is replaced");
        let moved = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().starts_with("lan.history.damaged-"));
        assert!(moved, "the damaged history is moved aside");
        assert!(
            ca.held_roots().iter().any(|kept| kept.trim() == soon.cert.trim()),
            "the replaced root is still held"
        );
    }
}
