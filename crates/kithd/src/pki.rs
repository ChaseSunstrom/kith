//! Cluster identity (PLAN.md §4.13): a CA made by the first node, one
//! certificate per node, and the join tokens that get a new node its own.
//!
//! Every node certificate names `<node>.node.kith` and `kith`. Nodes reach each
//! other by address, so a client checks that the server's certificate is from the
//! cluster CA and valid for `kith`: any member, not one member in particular.
//
// ponytail: the node that holds the CA key also makes each joiner's key pair, and sends
// it back over the pinned TLS channel. A signing request would keep the key on the
// joiner, but reading one needs an X.509 parser nothing else uses; the CA node can mint
// any certificate anyway. A node's certificate lasts days, and it asks for a new one for its own key
// in time (`renew`); a person's lasts ten years. (A Workload's
// pod's lasts two hours, for a key its node made: `workload_identity`.) The dates of a
// certificate are read by hand (`validity`): the one parser that would do it is a dev
// dependency of rcgen's, and the walk to them is a few lines.

use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, NameConstraints,
};
use ring::rand::SecureRandom;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig,
    SignatureScheme,
};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub mod kept;
pub mod lan;

/// The name every node certificate is valid for.
const ANY_NODE: &str = "kith";
/// What a node's own name is filed under in its certificate.
const NODE_SUFFIX: &str = ".node.kith";
/// And an Identity's. A name is one label, so neither can be made to look like the other.
const USER_SUFFIX: &str = ".user.kith";
/// In the certificate a node is given as it joins: `INDEX.born.kith`, an index of the store
/// by which its Node was there. A store that is past it and has no such Node had it deleted.
const BORN_SUFFIX: &str = ".born.kith";
/// A Workload's certificate names the Identity it runs as (`<identity>.runs.kith`), the
/// Workload (`<name>.<namespace>.workload.kith`) and the node it was made for
/// (`<node>.on.kith`): no node's and no Identity's own, so a kithd that knows none reads
/// no subject in it.
const RUNS_SUFFIX: &str = ".runs.kith";
const WORKLOAD_SUFFIX: &str = ".workload.kith";
const ON_SUFFIX: &str = ".on.kith";
/// How long a Workload's certificate lasts: it is made again at half.
pub const WORKLOAD_LIFE: Duration = Duration::from_secs(2 * 3600);
/// How long a node's certificate lasts when it is made again: fifteen days. The next is asked for after
/// five, and `kith node status` warns when half of them are over. (The first one, of a join or of the node
/// a cluster starts on, is good for [`FIRST_LIFE`]; so is any while a node runs a kithd that knows no
/// short ones: `renew::life`.)
pub const NODE_LIFE: Duration = Duration::from_secs(15 * 24 * 3600);
pub const FIRST_LIFE: Duration = Duration::from_secs(10 * 365 * 24 * 3600);
/// How long the one lasts that it shows as a server ([`Ca::serving_node`]): 398 days, made anew as often as
/// the short one. (So long can the node that makes them be gone before people's clients turn away; and Apple's
/// refuse one of more than 825 days, of a private CA too.)
pub const SERVES_LIFE: Duration = Duration::from_secs(398 * 24 * 3600);
/// With more life left than this, a certificate is one of ten years (a clock may be a day off). And no node's
/// counts as in its time that began longer ago, whatever its end says ([`shown_at`]).
const NODE_LIFE_MOST: u64 = NODE_LIFE.as_secs() + 24 * 3600;

/// How long before it is made a certificate begins, for a clock that is behind the signer's: a leader that was taken
/// can pull two nodes' clocks apart by 17 s a day (`clock.rs`), and what the one makes has to be good at the other.
/// Its end is counted from when it is made.
const EARLY: Duration = Duration::from_secs(3600);

/// [`EARLY`] for a certificate that is made again by its dates, reckoned from its beginning to its end
/// (`renewal_due`: a third of that is over, `ingress::due`: it is in the last third). At most a tenth of its life, or a short one would be due as soon as it is made.
pub(crate) fn early(life: Duration) -> Duration {
    EARLY.min(life / 10)
}

/// The time `early` before `now`, since 1970 as that is.
pub(crate) fn begins(now: u64, early: Duration) -> Duration {
    Duration::from_secs(now.saturating_sub(early.as_secs()))
}

/// A P-256 public key's SubjectPublicKeyInfo (DER) up to its point, as `KeyPair::generate`
/// makes them: the one kind of key a node may send for a Workload's certificate.
pub(crate) const P256_SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The point of a P-256 key a node made: rcgen signs for it without its private half.
struct NodeKey<'a>(&'a [u8]);

impl rcgen::PublicKeyData for NodeKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}
/// The point of the P-256 key `public` (SubjectPublicKeyInfo, DER), as `KeyPair::generate` makes them.
fn p256_point(public: &[u8]) -> Fallible<&[u8]> {
    let point = public
        .strip_prefix(&P256_SPKI)
        .filter(|point| point.len() == 65 && point[0] == 4);
    point.ok_or("the key is not a P-256 public key".into())
}

pub(crate) const TOKEN_LIFE: Duration = Duration::from_secs(3600);

type Fallible<T> = Result<T, String>;

fn tls<T>(what: &str, result: Result<T, impl std::fmt::Display>) -> Fallible<T> {
    result.map_err(|e| format!("{what}: {e}"))
}

/// A node name is one DNS label: it becomes `<name>.node.kith` (and that of an Identity
/// with a certificate `<name>.user.kith`).
pub fn valid_name(name: &str) -> Fallible<()> {
    let ok = (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    ok.then_some(()).ok_or(format!(
        "`{name}` cannot be named in a certificate: use 1 to 63 of a-z, 0-9 and `-`, not starting or ending with `-`"
    ))
}

/// What a node is: its name, its certificate and key, and the CA it trusts. All PEM.
#[derive(Clone)]
pub struct Identity {
    pub name: String,
    pub ca: String,
    pub cert: String,
    pub key: String,
}

/// The year `years` from now, for a certificate's last day.
fn year_in(years: i32) -> i32 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    1970 + (now / 31_556_952) as i32 + years
}

fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, "kith cluster CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    params.not_after = rcgen::date_time_ymd(year_in(20), 1, 1);
    params
}

/// The longest a host certificate may last.
const HOST_LIFE_MAX: Duration = Duration::from_secs(90 * 86_400);

/// `host` is a name the cluster CA will sign a server certificate for: two or more labels of
/// lowercase letters, digits and `-` (so no wildcard, `_` or space), the last not all digits (an
/// address), and not `kith` or under it (a node's or an Identity's name must not be had by a host).
fn host_name(host: &str) -> Fallible<()> {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let last = host.rsplit('.').next().unwrap_or_default();
    let fine = host.len() <= 253
        && host.contains('.')
        && host.split('.').all(label)
        && !last.bytes().all(|b| b.is_ascii_digit())
        && last != "kith";
    match fine {
        true => Ok(()),
        false => Err(format!(
            "`{host}` is not a name for a host certificate: lowercase labels of a-z, 0-9 and `-`, two or more, not an address, not under `kith`"
        )),
    }
}

/// The cluster's certificate authority: only a node that holds its key can admit nodes.
pub struct Ca {
    key: KeyPair,
    pub cert: String,
    /// Where the LAN CA's files go (`keep_in`).
    dir: Option<std::path::PathBuf>,
    lan: Mutex<Option<Arc<LanCa>>>,
    /// The LAN root for `.kith.local` (`lan_root`), kept once read or made.
    root: Mutex<Option<Arc<lan::Lan>>>,
}

/// The common name of the LAN CA below: the issuer of each certificate it signs (`ingress` tells
/// them apart from an authority's).
pub const LAN_CA_CN: &str = "kith LAN CA";

/// The certificate authority for names only a LAN knows (`issuer: cluster`): a key of its own,
/// that signs no node, Identity or Workload and that no mesh or Workload trusts, and a certificate
/// that holds it to the cluster's LAN domains (X.509 name constraints). That certificate, and not
/// the cluster's, is the one a phone or laptop is given (`kith ca export`).
pub struct LanCa {
    key: KeyPair,
    pub cert: String,
    domains: Vec<String>,
}

/// The LAN CA's certificate: constrained to `domains` and, whatever they are, kept out of the
/// zones the cluster answers for itself (`cluster.local` is under `local`).
fn lan_ca_params(domains: &[String]) -> CertificateParams {
    let dns = |names: Vec<&str>| {
        names
            .into_iter()
            .map(|d| GeneralSubtree::DnsName(d.to_string()))
            .collect()
    };
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, LAN_CA_CN);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    params.not_after = rcgen::date_time_ymd(year_in(10), 1, 1);
    // No address either: a DNS constraint holds no IP SAN, so every address is excluded.
    let mut excluded: Vec<GeneralSubtree> = dns(kith_api::kinds::RESERVED_ZONES.to_vec());
    excluded.push(GeneralSubtree::IpAddress(CidrSubnet::V4([0; 4], [0; 4])));
    excluded.push(GeneralSubtree::IpAddress(CidrSubnet::V6([0; 16], [0; 16])));
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: dns(domains.iter().map(String::as_str).collect()),
        excluded_subtrees: excluded,
    });
    // A serial of the domains, as well as the key's (rcgen's default is of the key alone): the
    // certificate made again for other domains is another certificate to a device, which a
    // browser imports beside the old one. At most 20 octets, positive.
    let hash = ring::digest::digest(&ring::digest::SHA256, domains.join(",").as_bytes());
    let mut serial = hash.as_ref()[..20].to_vec();
    serial[0] &= 0x7f;
    params.serial_number = Some(serial.into());
    params
}

impl LanCa {
    /// A server certificate for the LAN name `host` and a new key, as (certificate, key): good
    /// from a minute before `now` (seconds since 1970) for `life`, and for serving TLS only. It
    /// names no node, Identity or Workload. A short life is the only revocation there is. Not
    /// for a name `cluster_host_refused` refuses (the one rule the apply of a Service reads too).
    pub fn issue_host(&self, host: &str, now: u64, life: Duration) -> Fallible<(String, String)> {
        host_name(host)?;
        if let Some(refused) = kith_api::kinds::cluster_host_refused(host, Some(&self.domains)) {
            return Err(refused);
        }
        self.sign_host(host, now, life)
    }

    fn sign_host(&self, host: &str, now: u64, life: Duration) -> Fallible<(String, String)> {
        if life.is_zero() || life > HOST_LIFE_MAX {
            return Err("a host certificate lasts more than 0 and at most 90 days".into());
        }
        let mut params = tls("naming the certificate", CertificateParams::new(vec![host.to_string()]))?;
        // A Common Name is at most 64 characters (the name is in the SAN whatever it is).
        if host.len() <= 64 {
            params.distinguished_name.push(DnType::CommonName, host);
        }
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        // For a clock that is behind the CA holder's.
        params.not_before = rcgen::date_time_ymd(1970, 1, 1) + begins(now, early(life));
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now) + life;
        let key = tls("making the key", KeyPair::generate())?;
        let issuer = Issuer::new(lan_ca_params(&self.domains), &self.key);
        let cert = tls("signing the certificate", params.signed_by(&key, &issuer))?;
        Ok((cert.pem(), key.serialize_pem()))
    }
}

impl Ca {
    pub fn create() -> Fallible<Ca> {
        let key = tls("making the CA key", KeyPair::generate())?;
        let cert = tls("making the CA certificate", ca_params().self_signed(&key))?.pem();
        Ok(Ca {
            key,
            cert,
            dir: None,
            lan: Mutex::new(None),
            root: Mutex::new(None),
        })
    }

    /// A key pair and certificate for the node `name`, as (certificate, key).
    pub fn issue(&self, name: &str) -> Fallible<(String, String)> {
        self.issue_node(name, None)
    }

    /// The same, for a node whose Node was in the store by its index `born`.
    pub fn issue_born(&self, name: &str, born: u64) -> Fallible<(String, String)> {
        self.issue_node(name, Some(born))
    }

    fn issue_node(&self, name: &str, born: Option<u64>) -> Fallible<(String, String)> {
        let key = tls("making the key", KeyPair::generate())?;
        let cert = self.node_for(name, born, &key)?;
        Ok((cert, key.serialize_pem()))
    }

    /// The key can be pinned before committing a join. The certificate
    /// then names its actual birth in the log, never a predicted index.
    pub(crate) fn node_for(&self, name: &str, born: Option<u64>, key: &KeyPair) -> Fallible<String> {
        let mut names = vec![format!("{name}{NODE_SUFFIX}"), ANY_NODE.into()];
        names.extend(born.map(|born| format!("{born}{BORN_SUFFIX}")));
        let both = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
        let mut params = self.params(name, names, both)?;
        // (It says when it was made, as every other does: its age is what ends it, [`shown_at`]. A day early:
        // the clock of who is shown it may be some hours behind.)
        let day = Duration::from_secs(24 * 3600);
        params.not_before = rcgen::date_time_ymd(1970, 1, 1) + begins(kith_api::store::now(), day);
        let issuer = Issuer::new(ca_params(), &self.key);
        Ok(tls("signing the certificate", params.signed_by(key, &issuer))?.pem())
    }

    /// A key pair and certificate for the Identity `name`: good for calling the API, not
    /// for being a node. As (certificate, key, public key), the last to go in the Identity.
    pub fn issue_user(&self, name: &str) -> Fallible<(String, String, String)> {
        let names = vec![format!("{name}{USER_SUFFIX}")];
        let (cert, key) = self.sign(name, names, vec![ExtendedKeyUsagePurpose::ClientAuth])?;
        Ok((cert, key.serialize_pem(), key.public_key_pem()))
    }

    /// Is `public` (PEM) a P-256 public key a person may certify (the same check `issue_user_key`
    /// makes): refused before anything else is done with a request that sends it.
    pub fn check_user_key(public: &str) -> Fallible<()> {
        use rustls::pki_types::pem::PemObject;
        let spki = rustls::pki_types::SubjectPublicKeyInfoDer::from_pem_slice(public.as_bytes());
        let spki = spki.map_err(|e| format!("the publicKey is not a public key in PEM: {e}"))?;
        p256_point(spki.as_ref()).map(drop)
    }

    /// The certificate of user `name` for `public` (PEM, a P-256 public key the person made): the
    /// CA signs the key and never has the private half.
    pub fn issue_user_key(&self, name: &str, public: &str) -> Fallible<String> {
        use rustls::pki_types::pem::PemObject;
        valid_name(name)?;
        let spki = rustls::pki_types::SubjectPublicKeyInfoDer::from_pem_slice(public.as_bytes());
        let spki = spki.map_err(|e| format!("the publicKey is not a public key in PEM: {e}"))?;
        let point = p256_point(spki.as_ref())?;
        let names = vec![format!("{name}{USER_SUFFIX}")];
        let params = self.params(name, names, vec![ExtendedKeyUsagePurpose::ClientAuth])?;
        let issuer = Issuer::new(ca_params(), &self.key);
        Ok(tls("signing the certificate", params.signed_by(&NodeKey(point), &issuer))?.pem())
    }

    /// The certificate of the Workload `namespace/name` on the node `node`, running as the
    /// Identity `identity`, for the P-256 key `public` (SubjectPublicKeyInfo, DER) the node
    /// made: good for calling the API for [`WORKLOAD_LIFE`] from `now` (seconds since 1970).
    pub fn issue_workload(
        &self,
        identity: &str,
        (namespace, name): (&str, &str),
        node: &str,
        public: &[u8],
        now: u64,
    ) -> Fallible<String> {
        let point = p256_point(public)?;
        for part in [namespace, name, node] {
            valid_name(part)?;
        }
        let names = vec![
            format!("{identity}{RUNS_SUFFIX}"),
            format!("{name}.{namespace}{WORKLOAD_SUFFIX}"),
            format!("{node}{ON_SUFFIX}"),
        ];
        let mut params = self.params(identity, names, vec![ExtendedKeyUsagePurpose::ClientAuth])?;
        // For a clock that is behind the CA holder's. (Whole: it is made again by its file's age, not by its dates.)
        params.not_before = rcgen::date_time_ymd(1970, 1, 1) + begins(now, EARLY);
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now) + WORKLOAD_LIFE;
        let issuer = Issuer::new(ca_params(), &self.key);
        Ok(tls("signing the certificate", params.signed_by(&NodeKey(point), &issuer))?.pem())
    }

    /// Where the LAN CA's files are kept (beside the CA key). Without it the LAN CA lives as long
    /// as this `Ca` does.
    pub fn keep_in(mut self, dir: &Path) -> Ca {
        self.dir = Some(dir.to_path_buf());
        self
    }

    /// The LAN CA for the domains `named` (a Cluster's `spec.lanDomains`; none is the defaults):
    /// made on first use with a key of its own, which is kept like this CA's and goes nowhere,
    /// and a certificate that holds it to those domains. Asked for other domains, it is made
    /// again for them, with the same key.
    pub fn lan(&self, named: &[String]) -> Fallible<Arc<LanCa>> {
        let mut domains = kith_api::kinds::lan_domains(named);
        kith_sort::all(&mut domains);
        domains.dedup();
        let mut held = self.lan.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(lan) = held.as_ref().filter(|lan| lan.domains == domains) {
            return Ok(lan.clone());
        }
        // A file that is not there is none; one that is there and cannot be read is an error (a new
        // key made over it would end the CA every device trusts).
        let read = |file: &str| read_optional(self.dir.as_deref(), file);
        let key_pem = match held.as_ref() {
            Some(lan) => Some(lan.key.serialize_pem()),
            None => read("lan-ca.key")?,
        };
        let key = match &key_pem {
            Some(pem) => tls("reading the LAN CA key", KeyPair::from_pem(pem))?,
            None => tls("making the LAN CA key", KeyPair::generate())?,
        };
        // The certificate kept, if it was made for these domains: what was exported stays what it was.
        let kept = match read("lan-ca.domains")? {
            Some(kept) if kept.trim() == domains.join(",") && key_pem.is_some() => read("lan-ca.crt")?,
            _ => None,
        };
        let cert = match kept {
            Some(cert) => cert,
            None => {
                let cert = tls(
                    "making the LAN CA certificate",
                    lan_ca_params(&domains).self_signed(&key),
                )?
                .pem();
                if let Some(dir) = &self.dir {
                    let made = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
                    tls(&format!("creating {}", dir.display()), made)?;
                    // Whole or not at all, the key only when it is new (one that was read stays as it is).
                    let keep = |file: &str, text: &str| {
                        let path = dir.join(file);
                        tls(
                            &format!("writing {}", path.display()),
                            write_whole(&path, text.as_bytes()),
                        )
                    };
                    if key_pem.is_none() {
                        keep("lan-ca.key", &key.serialize_pem())?;
                    }
                    keep("lan-ca.crt", &cert)?;
                    // Last: it says the certificate is for these domains.
                    keep("lan-ca.domains", &domains.join(","))?;
                }
                cert
            }
        };
        let lan = Arc::new(LanCa { key, cert, domains });
        *held = Some(lan.clone());
        Ok(lan)
    }

    /// The certificate of the node `name` (born by the index `born`, if its certificate says) made
    /// again for the same key `public` (SubjectPublicKeyInfo, DER, P-256): so what the store
    /// keeps of the key, and every token and pin made of it, still holds. Good from a minute
    /// before `now` (seconds since 1970) for `life`.
    pub fn renew_node(
        &self,
        name: &str,
        born: Option<u64>,
        public: &[u8],
        now: u64,
        life: Duration,
    ) -> Fallible<String> {
        let both = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
        self.sign_again((name, born, public), now, life, both)
    }

    /// The certificate the node shows whoever calls it, for the same key: a server's alone, so it asks
    /// nothing of anyone, and good for [`SERVES_LIFE`]. (Who calls may be a person's kubectl or browser: they
    /// know no Node, only the CA and the dates, and may be the only way to the machine.)
    pub fn serving_node(&self, name: &str, born: Option<u64>, public: &[u8], now: u64) -> Fallible<String> {
        let server = vec![ExtendedKeyUsagePurpose::ServerAuth];
        self.sign_again((name, born, public), now, SERVES_LIFE, server)
    }

    fn sign_again(
        &self,
        (name, born, public): (&str, Option<u64>, &[u8]),
        now: u64,
        life: Duration,
        usages: Vec<ExtendedKeyUsagePurpose>,
    ) -> Fallible<String> {
        let point = p256_point(public)?;
        let mut names = vec![format!("{name}{NODE_SUFFIX}"), ANY_NODE.into()];
        names.extend(born.map(|born| format!("{born}{BORN_SUFFIX}")));
        let mut params = self.params(name, names, usages)?;
        params.not_before = rcgen::date_time_ymd(1970, 1, 1) + begins(now, early(life));
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now) + life;
        let issuer = Issuer::new(ca_params(), &self.key);
        Ok(tls("signing the certificate", params.signed_by(&NodeKey(point), &issuer))?.pem())
    }

    fn params(
        &self,
        name: &str,
        names: Vec<String>,
        usages: Vec<ExtendedKeyUsagePurpose>,
    ) -> Fallible<CertificateParams> {
        valid_name(name)?;
        let mut params = tls("naming the certificate", CertificateParams::new(names))?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = usages;
        params.use_authority_key_identifier_extension = true;
        params.not_after = rcgen::date_time_ymd(year_in(10), 1, 1);
        Ok(params)
    }

    fn sign(
        &self,
        name: &str,
        names: Vec<String>,
        usages: Vec<ExtendedKeyUsagePurpose>,
    ) -> Fallible<(String, KeyPair)> {
        let params = self.params(name, names, usages)?;
        let key = tls("making the key", KeyPair::generate())?;
        // The issuer is rebuilt from the same parameters the CA certificate was made with.
        let issuer = Issuer::new(ca_params(), &self.key);
        let cert = tls("signing the certificate", params.signed_by(&key, &issuer))?;
        Ok((cert.pem(), key))
    }
}

/// The text of `file` in `dir`: none with no directory or no such file; an error when the file is
/// there and cannot be read (a new key made over it would end the CA every device trusts).
fn read_optional(dir: Option<&Path>, file: &str) -> Fallible<Option<String>> {
    let Some(dir) = dir else { return Ok(None) };
    match std::fs::read_to_string(dir.join(file)) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("reading {file}: {e}")),
    }
}

fn write_private(path: &Path, text: &str) -> Fallible<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    let file = options.write(true).create(true).truncate(true).mode(0o600).open(path);
    tls(
        &format!("writing {}", path.display()),
        // (On the disk before the next file: a machine that loses power a moment after
        // its first start must not come back with a certificate and half a key.)
        file.and_then(|mut file| file.write_all(text.as_bytes()).and_then(|()| file.sync_all())),
    )
}

/// `bytes` into `path` whole or not at all: a temp file beside it, synced, renamed over it, and
/// the directory synced after. A power cut leaves the old file or the new one, never a torn
/// one, and a read of a torn or empty file (from before) is the caller's to call none.
pub fn write_whole(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let new = path.with_extension("new");
    // (A file of its own, never what is at that name: a directory may be one kithd's serving part makes
    // files in, `--split`, and a link it put there is not followed by its root part.)
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&new, path)?;
    kith_api::sync_parent(path)
}

/// Load what `save` wrote into `dir`: the identity, and the CA if this node holds its key.
pub fn load(dir: &Path) -> Fallible<Option<(Identity, Option<Ca>)>> {
    if !dir.join("node.crt").exists() {
        return Ok(None);
    }
    let read = |file: &str| {
        let path = dir.join(file);
        tls(&format!("reading {}", path.display()), std::fs::read_to_string(&path))
    };
    let identity = Identity {
        name: read("name")?.trim().to_string(),
        ca: read("ca.crt")?,
        cert: read("node.crt")?,
        key: read("node.key")?,
    };
    let ca = match dir.join("ca.key").exists() {
        true => Some(Ca {
            key: tls("reading the CA key", KeyPair::from_pem(&read("ca.key")?))?,
            cert: identity.ca.clone(),
            dir: Some(dir.to_path_buf()),
            lan: Mutex::new(None),
            root: Mutex::new(None),
        }),
        false => None,
    };
    Ok(Some((identity, ca)))
}

pub fn save(dir: &Path, identity: &Identity, ca: Option<&Ca>) -> Fallible<()> {
    let made = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
    tls(&format!("creating {}", dir.display()), made)?;
    if let Some(ca) = ca {
        write_private(&dir.join("ca.key"), &ca.key.serialize_pem())?;
    }
    write_private(&dir.join("node.key"), &identity.key)?;
    write_private(&dir.join("ca.crt"), &identity.ca)?;
    write_private(&dir.join("name"), &identity.name)?;
    // Last: `load` takes its presence to mean the rest is there.
    write_private(&dir.join("node.crt"), &identity.cert)?;
    tls(
        &format!("writing {}", dir.display()),
        std::fs::File::open(dir).and_then(|dir| dir.sync_all()),
    )
}

fn certs(pem: &str) -> Fallible<Vec<CertificateDer<'static>>> {
    let certs: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect();
    let certs = tls("reading a certificate", certs)?;
    (!certs.is_empty())
        .then_some(certs)
        .ok_or("no certificate in the PEM text".into())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The cluster CA is one certificate. Text with more is refused: a second one would be
/// trusted without being what the join token pinned.
fn ca_cert(ca: &str) -> Fallible<CertificateDer<'static>> {
    let mut certs = certs(ca)?;
    match certs.len() {
        1 => Ok(certs.remove(0)),
        more => Err(format!("a cluster CA is one certificate, not {more}")),
    }
}

/// SHA-256 of the CA certificate: what a join token pins.
pub fn fingerprint(ca: &str) -> Fallible<String> {
    Ok(hex(ring::digest::digest(&ring::digest::SHA256, &ca_cert(ca)?).as_ref()))
}

fn roots(ca: &str) -> Fallible<Arc<RootCertStore>> {
    let mut roots = RootCertStore::empty();
    tls("trusting the cluster CA", roots.add(ca_cert(ca)?))?;
    Ok(Arc::new(roots))
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// TLS for the node API: a client may come without a certificate (to join), and one it
/// does present must be from the cluster CA. (Tests: kithd serves [`served`] with its [`Live`].)
#[cfg_attr(not(test), allow(dead_code))]
pub fn server_config(identity: &Identity) -> Fallible<Arc<ServerConfig>> {
    served(&identity.ca, Live::new(identity)?, None)
}

/// Says whether the certificate of a client has been revoked: asked of each one that is
/// verified, in the handshake, so a revoked one is refused before a request is sent.
pub type Revoked = Arc<dyn Fn(&CertificateDer<'_>) -> bool + Send + Sync>;

/// [`server_config`] showing `live` (so a certificate made again is shown at the next handshake),
/// and refusing in the handshake a client certificate `revoked` says is.
pub fn served(ca: &str, live: Arc<Live>, revoked: Option<Revoked>) -> Fallible<Arc<ServerConfig>> {
    served_late(ca, live, revoked, None)
}

/// [`served`], and a node's certificate outside its time is let in where `stands` says so: that the node's Node
/// stands with that very key, or may not have been heard of yet (`cluster::known`).
pub fn served_late(
    ca: &str,
    live: Arc<Live>,
    revoked: Option<Revoked>,
    stands: Option<Revoked>,
) -> Fallible<Arc<ServerConfig>> {
    let verifier = WebPkiClientVerifier::builder_with_provider(roots(ca)?, provider())
        .allow_unauthenticated()
        .build();
    let verifier = Refusing(tls("setting up TLS", verifier)?, revoked, stands);
    let mut config = tls(
        "setting up TLS",
        ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions(),
    )?
    .with_client_cert_verifier(Arc::new(verifier))
    .with_cert_resolver(live);
    // No sessions to resume (and so no tickets sent): a resumed connection takes the client's
    // certificate from its session and does not verify it again, so a certificate revoked after
    // its first handshake would go on getting in. (The server's default is a cache of 256.)
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// The CA's own check of a client certificate, and then the node's: nothing the CA signed is
/// let in once `Revoked` says it is not good.
/// A node's outside its time is let in where the third says so ([`served_late`]), as [`Subject::Late`]; no one
/// else's is.
struct Refusing(Arc<dyn ClientCertVerifier>, Option<Revoked>, Option<Revoked>);

impl std::fmt::Debug for Refusing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Refusing").field("revoked", &self.1.is_some()).finish()
    }
}

/// What `verify` says of the certificate `cert` at `now`; of a node's outside its time, at the end of
/// its time that is nearest. (That it has ended is asked of each request, [`Subject::Late`]: a node
/// that was off for weeks, one whose clock is wrong, one whose issuer is gone are still nodes.)
fn in_its_time<T>(
    cert: &CertificateDer<'_>,
    now: UnixTime,
    verify: impl Fn(UnixTime) -> Result<T, rustls::Error>,
) -> Result<T, rustls::Error> {
    match (subject_of(cert), validity(cert)) {
        (Some(Subject::Node(..)), Some((from, to))) if from <= to => {
            let at = now.as_secs().clamp(from, to);
            verify(UnixTime::since_unix_epoch(Duration::from_secs(at)))
        }
        _ => verify(now),
    }
}

impl ClientCertVerifier for Refusing {
    fn offer_client_auth(&self) -> bool {
        self.0.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.0.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.0.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let verify = |at| self.0.verify_client_cert(end_entity, intermediates, at);
        let verified = match self.2.as_ref().is_some_and(|stands| stands(end_entity)) {
            true => in_its_time(end_entity, now, verify)?,
            false => verify(now)?,
        };
        match &self.1 {
            Some(revoked) if revoked(end_entity) => Err(rustls::Error::InvalidCertificate(CertificateError::Revoked)),
            _ => Ok(verified),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// The certificate a node shows, as a server and as a client, and the key it signs with.
/// Both configurations hold the one of these, so a certificate made again is shown at the
/// next handshake, with no restart: connections already open keep the one they began with.
#[derive(Debug)]
pub struct Live {
    key: Arc<dyn SigningKey>,
    shown: RwLock<Arc<CertifiedKey>>,
    /// What it shows as a server, where it has one for that ([`Ca::serving_node`]).
    serves: RwLock<Option<Arc<CertifiedKey>>>,
}

/// The chain `pem` with `key`, if the key is the one the leaf is for.
fn pair(key: &Arc<dyn SigningKey>, pem: &str) -> Fallible<Arc<CertifiedKey>> {
    let certified = CertifiedKey::new(certs(pem)?, key.clone());
    tls("a certificate and its key", certified.keys_match())?;
    Ok(Arc::new(certified))
}

impl Live {
    pub fn new(me: &Identity) -> Fallible<Arc<Live>> {
        let key = tls("reading the node key", PrivateKeyDer::from_pem_slice(me.key.as_bytes()))?;
        let key = tls("reading the node key", provider().key_provider.load_private_key(key))?;
        let shown = RwLock::new(pair(&key, &me.cert)?);
        let serves = RwLock::default();
        Ok(Arc::new(Live { key, shown, serves }))
    }

    pub fn current(&self) -> Arc<CertifiedKey> {
        self.shown
            .read()
            .expect("nothing panics holding the certificate")
            .clone()
    }

    /// The certificate shown to whoever calls this node.
    pub fn serves(&self) -> Option<Arc<CertifiedKey>> {
        self.serves
            .read()
            .expect("nothing panics holding the certificate")
            .clone()
    }

    /// Show `pem` to whoever calls from now on. Only one for the key held is taken.
    pub fn serve(&self, pem: &str) -> Fallible<()> {
        let new = self.parse(pem)?;
        *self.serves.write().expect("nothing panics holding the certificate") = Some(new);
        Ok(())
    }

    /// Show the certificate `pem` from now on. Only one for the key held is taken.
    pub fn swap(&self, pem: &str) -> Fallible<()> {
        self.show(self.parse(pem)?);
        Ok(())
    }

    /// The certificate `pem`, if it is for the key held: to be kept on disk before it is shown.
    pub fn parse(&self, pem: &str) -> Fallible<Arc<CertifiedKey>> {
        pair(&self.key, pem)
    }

    pub fn show(&self, new: Arc<CertifiedKey>) {
        *self.shown.write().expect("nothing panics holding the certificate") = new;
    }
}

impl Live {
    /// Of the two it has, what it shows at `now` to whoever calls: one in its time over one that is not, and
    /// then the one that ends last (where the cluster makes them for ten years for now, that one).
    pub fn answers(&self, now: u64) -> Arc<CertifiedKey> {
        let current = self.current();
        let good = |shown: &Arc<CertifiedKey>| {
            let (from, to) = validity(shown.cert.first()?)?;
            Some((from <= now && now < to, to))
        };
        match self.serves() {
            Some(serves) if good(&serves) > good(&current) => serves,
            _ => current,
        }
    }
}

impl ResolvesServerCert for Live {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.answers(kith_api::store::now()))
    }
}

impl ResolvesClientCert for Live {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The `notBefore` and `notAfter` of a certificate (DER), in seconds since 1970. Read by
/// walking the DER to them (certificate, TBS, version, serial, algorithm, issuer, validity),
/// as no parser here gives them; none if it does not read as one.
pub fn validity(cert: &[u8]) -> Option<(u64, u64)> {
    /// One DER element: its tag, its content and what follows it.
    fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, der) = der.split_first()?;
        let (&first, der) = der.split_first()?;
        let (len, der) = match first {
            0..=0x7f => (first as usize, der),
            0x81..=0x84 => {
                let width = (first & 0x7f) as usize;
                let (len, der) = der.split_at_checked(width)?;
                (len.iter().fold(0, |len, byte| len << 8 | *byte as usize), der)
            }
            _ => return None,
        };
        let (content, rest) = der.split_at_checked(len)?;
        Some((tag, content, rest))
    }
    /// A UTCTime (`YYMMDDHHMMSSZ`, 1950 to 2049) or a GeneralizedTime (`YYYYMMDDHHMMSSZ`).
    fn time(der: &[u8]) -> Option<(u64, &[u8])> {
        let (tag, text, rest) = element(der)?;
        let digits = match (tag, text) {
            (0x17, [digits @ .., b'Z']) if digits.len() == 12 => digits,
            (0x18, [digits @ .., b'Z']) if digits.len() == 14 => digits,
            _ => return None,
        };
        let number = |at: usize, width: usize| -> Option<i64> {
            digits[at..at + width]
                .iter()
                .try_fold(0i64, |n, b| b.is_ascii_digit().then(|| n * 10 + (b - b'0') as i64))
        };
        let (year, at) = match tag {
            0x17 => (number(0, 2)?, 2),
            _ => (number(0, 4)?, 4),
        };
        let year = if tag == 0x17 {
            year + if year >= 50 { 1900 } else { 2000 }
        } else {
            year
        };
        let (month, day) = (number(at, 2)?, number(at + 2, 2)?);
        let (hour, minute, second) = (number(at + 4, 2)?, number(at + 6, 2)?, number(at + 8, 2)?);
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        // Days from 1970 by the civil calendar (March first, so February's end is the year's).
        let y = if month <= 2 { year - 1 } else { year };
        let era = y.div_euclid(400);
        let year_of_era = y - era * 400;
        let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        let days = era * 146_097 + day_of_era - 719_468;
        let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
        Some((u64::try_from(seconds).ok()?, rest))
    }
    let (_, certificate, _) = element(cert)?;
    let (_, tbs, _) = element(certificate)?;
    // (A version is [0] and left out in v1; then serial, signature algorithm and issuer.)
    let mut rest = tbs;
    if let (0xa0, _, after) = element(rest)? {
        rest = after;
    }
    for _ in 0..3 {
        rest = element(rest)?.2;
    }
    let (_, dates, _) = element(rest)?;
    let (from, rest) = time(dates)?;
    let (to, _) = time(rest)?;
    Some((from, to))
}

/// Whether a certificate good from `from` to `to` (seconds since 1970) is to be made again at
/// `now`: a third of its life is over, or it is one of ten years ([`long`]).
pub fn renewal_due(from: u64, to: u64, now: u64) -> bool {
    let life = to.saturating_sub(from).min(NODE_LIFE.as_secs());
    long(to, now) || to.saturating_sub(now) * 3 < life * 2
}

/// How long a node may be taken for itself by one shown at `now` that is good from `from` to `to`
/// ([`shown_at`]).
pub fn counts_for(from: u64, to: u64, now: u64) -> Duration {
    Duration::from_secs(to.min(from.saturating_add(NODE_LIFE_MOST)).saturating_sub(now))
}

/// Whether a certificate that ends at `to` has more life left at `now` than one made today is given.
pub fn long(to: u64, now: u64) -> bool {
    to.saturating_sub(now) > NODE_LIFE_MOST
}

/// TLS for the node's own registry, for this start only: a certificate for `localhost`
/// that nobody signed and no file holds (DER, for the one client that is to trust it),
/// and the server that shows it.
pub fn local_config() -> Fallible<(Vec<u8>, Arc<ServerConfig>)> {
    let key = tls("making the registry's key", KeyPair::generate())?;
    let names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    let params = tls("making the registry's certificate", CertificateParams::new(names))?;
    let cert = tls("making the registry's certificate", params.self_signed(&key))?;
    let der = cert.der().clone();
    let config = tls(
        "setting up TLS",
        ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions(),
    )?
    .with_no_client_auth()
    .with_single_cert(vec![der.clone()], PrivateKeyDer::Pkcs8(key.serialize_der().into()));
    Ok((der.to_vec(), Arc::new(tls("setting up TLS", config)?)))
}

/// A certificate chain and its key (both PEM) as a server shows them for `host`. Not if the
/// key is another certificate's, or the leaf does not name `host`.
pub fn certified(chain: &str, key: &str, host: &str) -> Fallible<rustls::sign::CertifiedKey> {
    let key = tls("reading a key", PrivateKeyDer::from_pem_slice(key.as_bytes()))?;
    let key = tls("reading a key", provider().key_provider.load_private_key(key))?;
    let chain = certs(chain)?;
    {
        let leaf = tls("reading a certificate", webpki::EndEntityCert::try_from(&chain[0]))?;
        let name = tls(&format!("a certificate for {host}"), ServerName::try_from(host))?;
        tls(
            &format!("a certificate for {host}"),
            leaf.verify_is_valid_for_subject_name(&name),
        )?;
    }
    let certified = rustls::sign::CertifiedKey::new(chain, key);
    tls("a certificate and its key", certified.keys_match())?;
    Ok(certified)
}

/// TLS for clients from anywhere: which certificate they get is up to `certificates`
/// (by the name they ask for). HTTP/1.1 is all that is offered: what is behind is not
/// asked what else it speaks.
pub fn ingress_config(certificates: Arc<dyn rustls::server::ResolvesServerCert>) -> Fallible<Arc<ServerConfig>> {
    let config = tls(
        "setting up TLS",
        ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions(),
    )?;
    let mut config = config.with_no_client_auth().with_cert_resolver(certificates);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Checks a server like any other, but for the name every node has rather than the address dialled.
/// With a pin, it has to be that node besides: its name, and the key its Node names if it names one.
#[derive(Debug)]
struct AnyNode(Arc<WebPkiServerVerifier>, Option<Held>);

/// A node a join names (a worker's first): its name, and the print of its key ([`key_print`]).
pub type Pin = (String, Option<String>);

/// The one node a client will talk to: who it is, and the print of its key.
pub type Held = (Who, Option<String>);

/// A node by its name, or by its id in Raft (which its name gives, `kith_store::node_id`).
#[derive(Clone, Debug, PartialEq)]
pub enum Who {
    Name(String),
    /// For a voter that has no Node in the store, which is all a Raft link has then. Weaker than
    /// a name: the id is a 64-bit hash, so any name of the CA's that hashes to it is taken for the
    /// voter. (Only a Node's name and key pin a voter that has a Node; `join` refuses a name
    /// whose id a Node already has.)
    Id(kith_store::NodeId),
}

impl Who {
    fn is(&self, name: &str) -> bool {
        match self {
            Who::Name(called) => called == name,
            Who::Id(id) => kith_store::node_id(name) == *id,
        }
    }
}

impl std::fmt::Display for Who {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Who::Name(name) => write!(f, "node {name}"),
            Who::Id(id) => write!(f, "the voter with raft id {id}"),
        }
    }
}

/// Is the certificate `cert` the node's that `pin` names?
fn pinned(cert: &CertificateDer<'_>, pin: &Held) -> bool {
    let Some(Subject::Node(name, key, _)) = subject_of(cert) else {
        return false;
    };
    pin.0.is(&name) && pin.1.as_ref().is_none_or(|print| *print == key_print(&key))
}

/// Why a certificate is not the pinned node's: names the node that was called and who answered.
fn unpinned(cert: &CertificateDer<'_>, pin: &Held) -> String {
    let called = &pin.0;
    match subject_of(cert) {
        Some(Subject::Node(name, ..)) if called.is(&name) => {
            format!("{called} answered with another key than its Node names")
        }
        Some(Subject::Node(name, ..)) => format!("{called} was called, and node {name} answered"),
        _ => format!("{called} was called, and what answered is no node of the cluster"),
    }
}

impl ServerCertVerifier for AnyNode {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _dialled: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let name = ServerName::try_from(ANY_NODE).expect("a DNS name");
        let verify = |at| self.0.verify_server_cert(end_entity, intermediates, &name, ocsp, at);
        // (Pinned to its key, a node is known by more than a date: its Node says the key is its own.)
        let verified = match &self.1 {
            Some((_, Some(_))) => in_its_time(end_entity, now, verify)?,
            _ => verify(now)?,
        };
        match &self.1 {
            Some(pin) if !pinned(end_entity, pin) => Err(rustls::Error::General(unpinned(end_entity, pin))),
            _ => Ok(verified),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// TLS for calling a node: its certificate must be from `ca`. With `me`, ours is presented (the
/// one it holds at each handshake). With `pin`, only the node it names is called, whoever
/// answers at the address.
pub fn client_config(ca: &str, me: Option<Arc<Live>>, pin: Option<Held>) -> Fallible<ClientConfig> {
    let verifier = WebPkiServerVerifier::builder_with_provider(roots(ca)?, provider()).build();
    let builder = tls(
        "setting up TLS",
        ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions(),
    )?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyNode(tls("setting up TLS", verifier)?, pin)));
    Ok(match me {
        None => builder.with_no_client_auth(),
        Some(live) => builder.with_client_cert_resolver(live),
    })
}

/// TLS for asking the node that made a join token (`maker`: its name and key print) for the
/// CA, which the joiner does not have yet: only that node is taken (the handshake shows it
/// holds that key). Nothing else of its certificate is checked here: the CA it hands over is
/// checked against the token, and the join itself goes through [`client_config`] with both.
/// With no maker (a token from before tokens named one), whoever answers is taken.
pub fn maker_config(maker: Option<(&str, &str)>) -> Fallible<ClientConfig> {
    let held = maker.map(|(name, print)| (Who::Name(name.into()), Some(print.into())));
    let maker = Maker(held, provider());
    let builder = tls(
        "setting up TLS",
        ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions(),
    )?;
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(maker))
        .with_no_client_auth())
}

#[derive(Debug)]
struct Maker(Option<Held>, Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for Maker {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _dialled: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let Some(pin) = self.0.as_ref().filter(|pin| !pinned(end_entity, pin)) else {
            return Ok(ServerCertVerified::assertion());
        };
        // (Nobody has checked this certificate: the name in it is only what it says.)
        let said = match subject_of(end_entity) {
            Some(Subject::Node(name, ..)) if pin.0.is(&name) => {
                format!("a certificate naming {name} answered, with another key than the token names")
            }
            Some(Subject::Node(name, ..)) => format!("a certificate naming {name} answered"),
            _ => "what answered shows no node's certificate".to_string(),
        };
        Err(rustls::Error::General(format!("{} was called, and {said}", pin.0)))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.1.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.1.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.1.signature_verification_algorithms.supported_schemes()
    }
}

/// Whose a verified client certificate is.
#[derive(Clone, Debug, PartialEq)]
pub enum Subject {
    /// A node (a `Node`) whose certificate has ended, or has not begun, by this node's clock (`ended`), or
    /// began longer ago than one made today lasts, though it ends in years. It is nobody but where
    /// `cluster::late` takes it for the node it names.
    Late { node: Box<Subject>, ended: bool },
    /// A node, the public key (DER) the certificate is for, and the index of the store by
    /// which its Node was there, if the certificate says: it stands for the node only
    /// while that node's Node names the same key (`cluster::admitted`).
    Node(String, Vec<u8>, Option<u64>),
    /// An Identity, and the public key (DER) the certificate is for: it stands for the
    /// Identity only while that names the same key.
    User(String, Vec<u8>),
    /// A Workload's pod: the Identity it runs as, and the Workload's namespace and name, and
    /// the node the certificate was made for. It stands for the Identity only while the store
    /// says that Workload, placed on that node, runs as it ([`crate::workload_identity::stands`]).
    Workload {
        identity: String,
        namespace: String,
        name: String,
        node: String,
    },
}

/// Whose the verified certificate `cert` is as it is shown at `now` (seconds since 1970).
pub fn shown_at(cert: &CertificateDer<'_>, now: u64) -> Option<Subject> {
    let subject = subject_of(cert)?;
    let dates = validity(cert);
    let ended = dates.is_some_and(|(from, to)| now < from || now > to);
    // (One of ten years, of a join, from before the short ones or made while a node knew none: a copy of it
    // is worth no more days than a short one's.)
    let old = dates.is_some_and(|(from, _)| now.saturating_sub(from) > NODE_LIFE_MOST);
    Some(match &subject {
        Subject::Node(..) if ended || old => Subject::Late {
            node: Box::new(subject),
            ended,
        },
        _ => subject,
    })
}

pub fn subject_of(cert: &CertificateDer<'_>) -> Option<Subject> {
    let cert = webpki::EndEntityCert::try_from(cert).ok()?;
    let named = |suffix| cert.valid_dns_names().find_map(|name| name.strip_suffix(suffix));
    match (named(NODE_SUFFIX), named(USER_SUFFIX)) {
        (Some(node), _) => Some(Subject::Node(
            node.into(),
            cert.subject_public_key_info().to_vec(),
            named(BORN_SUFFIX).and_then(|born| born.parse().ok()),
        )),
        (None, Some(user)) => Some(Subject::User(user.into(), cert.subject_public_key_info().to_vec())),
        (None, None) => {
            let (name, namespace) = named(WORKLOAD_SUFFIX)?.split_once('.')?;
            Some(Subject::Workload {
                identity: named(RUNS_SUFFIX)?.into(),
                namespace: namespace.into(),
                name: name.into(),
                node: named(ON_SUFFIX)?.into(),
            })
        }
    }
}

/// What a Node keeps of its node's certificate (`status.certificate`): SHA-256 of the
/// public key (DER) it is for.
pub fn key_print(der: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, der).as_ref())
}

/// [`key_print`] of the certificate `pem`.
pub fn print_of(pem: &str) -> Fallible<String> {
    let der = ca_cert(pem)?;
    let cert = tls("reading a certificate", webpki::EndEntityCert::try_from(&der))?;
    Ok(key_print(&cert.subject_public_key_info()))
}

/// [`key_print`] of the key `pem` (an Identity's `publicKey`); none if it is not a key.
pub fn print_of_key(pem: &str) -> Option<String> {
    let key = rustls::pki_types::SubjectPublicKeyInfoDer::from_pem_slice(pem.as_bytes()).ok()?;
    Some(key_print(key.as_ref()))
}

/// Is `pem` (an Identity's `publicKey`) the key `der`?
pub fn same_key(pem: &str, der: &[u8]) -> bool {
    rustls::pki_types::SubjectPublicKeyInfoDer::from_pem_slice(pem.as_bytes()).is_ok_and(|key| key.as_ref() == der)
}

/// Join tokens: `kith1.<secret>.<CA fingerprint>.<maker's key print>.<maker's name>`. The
/// secret is good once, for an hour, on the node that made it; the rest lets the joiner
/// check it is talking to that node, and no other node of the CA, before it sends anything.
/// A token from before (and a claim token) is the first three parts alone. Whoever made it
/// says what the node it lets in is ([`Lets`]): the node that joins does not.
#[derive(Default)]
pub struct Tokens(Mutex<Vec<Ticket>>);

struct Ticket {
    digest: [u8; 32],
    made: Instant,
    lets: Lets,
    pending: Option<PendingJoin>,
    held: Option<HeldBack>,
}

/// A token whoever is on the network may have read (netboot's): it lets a node in once an admin says the code
/// that the machine shows on its own console, and only the node that sends that code.
struct HeldBack {
    /// The machine it was made for, by its network card.
    machine: String,
    code: Option<String>,
    /// Who asked with another code or before one was said, and the digest of the code it sent: the last few,
    /// for the admin to see.
    asked: std::collections::VecDeque<(String, IpAddr, [u8; 32])>,
}

/// A machine that is waited for: its card, whether a code was said for it, whether anyone that asked sent that
/// very code (if not, it was mistyped, or its machine is not up), and who asked in vain.
#[derive(Default)]
pub struct Waited {
    pub machine: String,
    pub approved: bool,
    pub shown: bool,
    pub asked: Vec<(String, IpAddr)>,
}

/// How many of those that asked are kept of one token.
const ASKED: usize = 8;

/// The letters of a code: none that looks like another.
const LETTERS: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// A code for a machine to show on its console: 40 random bits, `XXXX-XXXX`.
pub fn code() -> String {
    let bits = u64::from_be_bytes(crate::crypt::random::<8>());
    let letter = |n: u32| char::from(LETTERS[(bits >> (5 * n)) as usize & 31]);
    (0..4).map(letter).chain(['-']).chain((4..8).map(letter)).collect()
}

/// `code` as it is compared: a person types it.
fn plain(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase()
}

// The key belongs to one live token and one exact roaming identity. A
// late registration can commit after the caller stopped waiting. Discard
// the key with the ticket on use, expiry or a restart of the issuer.
struct PendingJoin {
    name: String,
    mesh: String,
    key: Arc<KeyPair>,
}

/// What a join token's maker said of the node it lets in.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Lets {
    Control,
    /// A worker (`spec.trust`): it is sent a view of the store, never the store.
    Worker,
    /// A worker that serves ingress: its view holds the certificates of the cluster's
    /// exposed hosts as well (`spec.ingress`, written by the node that admits it).
    WorkerIngress,
}

fn digest(secret: &str) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, secret.as_bytes());
    digest.as_ref().try_into().expect("SHA-256 is 32 bytes")
}

/// A token's secret, its CA's fingerprint, and the node that made it (name, key print).
pub type TokenParts<'a> = (&'a str, &'a str, Option<(&'a str, &'a str)>);

/// The secret and the CA fingerprint of a token, and the node that made it (its name and
/// key print) where the token names one.
pub fn token_parts(token: &str) -> Fallible<TokenParts<'_>> {
    let mut parts = token.trim().split('.');
    let mut next = || parts.next();
    // (Lowercase only: the key print is compared as `key_print` writes it.)
    let hash = |part: &str| part.len() == 64 && part.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    match (next(), next(), next(), next(), next(), next()) {
        (Some("kith1"), Some(secret), Some(ca), None, ..) if secret.len() == 64 && ca.len() == 64 => {
            Ok((secret, ca, None))
        }
        (Some("kith1"), Some(secret), Some(ca), Some(print), Some(name), None)
            if secret.len() == 64 && ca.len() == 64 && hash(print) && valid_name(name).is_ok() =>
        {
            Ok((secret, ca, Some((name, print))))
        }
        _ => Err("that is not a join token (`kith node token` prints one)".into()),
    }
}

impl Tokens {
    /// A token of the CA `ca`; `maker` (this node) is named in it if given: a claim token,
    /// which is sent by hand, names none.
    pub fn mint(&self, ca: &str, maker: Option<&Identity>, lets: Lets) -> Fallible<String> {
        let maker = match maker {
            Some(me) => format!(".{}.{}", print_of(&me.cert)?, me.name),
            None => String::new(),
        };
        let mut secret = [0u8; 32];
        let filled = ring::rand::SystemRandom::new().fill(&mut secret);
        filled.map_err(|_| "no random bytes from the system")?;
        let secret = hex(&secret);
        let mut tokens = self.0.lock().expect("nothing panics holding the tokens");
        tokens.retain(|ticket| ticket.made.elapsed() < TOKEN_LIFE);
        tokens.push(Ticket {
            digest: digest(&secret),
            made: Instant::now(),
            lets,
            pending: None,
            held: None,
        });
        Ok(format!("kith1.{secret}.{}{maker}", fingerprint(ca)?))
    }

    /// Called under the issuer's join lock. Check the binding before
    /// looking at the Node. Allocate a key only after validating the join.
    pub(crate) fn registration_key(
        &self,
        token: &str,
        name: &str,
        mesh: Option<&str>,
        create: bool,
    ) -> Fallible<Option<Arc<KeyPair>>> {
        let (secret, ..) = token_parts(token)?;
        let wanted = digest(secret);
        let mut tokens = self.0.lock().expect("nothing panics holding the tokens");
        tokens.retain(|ticket| ticket.made.elapsed() < TOKEN_LIFE);
        let ticket = tokens
            .iter_mut()
            .find(|ticket| ticket.digest == wanted)
            .ok_or("the join token has expired")?;
        if let Some(join) = &ticket.pending {
            if join.name != name || Some(join.mesh.as_str()) != mesh {
                return Err("retry this token with the original node name and mesh key".into());
            }
            return Ok(Some(join.key.clone()));
        }
        if !create {
            return Ok(None);
        }
        let mesh = mesh.ok_or("no mesh key on a roaming registration")?;
        let key = Arc::new(KeyPair::generate().map_err(|e| e.to_string())?);
        ticket.pending = Some(PendingJoin {
            name: name.to_owned(),
            mesh: mesh.to_owned(),
            key: key.clone(),
        });
        Ok(Some(key))
    }

    /// Holds back the token `token` until [`Tokens::say`] is told the code of `machine`.
    pub fn hold(&self, token: &str, machine: &str) {
        let wanted = token_parts(token).map(|(secret, ..)| digest(secret));
        let mut tokens = self.0.lock().expect("nothing panics holding the tokens");
        if let Some(ticket) = tokens.iter_mut().find(|ticket| Ok(ticket.digest) == wanted) {
            ticket.held = Some(HeldBack {
                machine: machine.to_string(),
                code: None,
                asked: Default::default(),
            });
        }
    }

    /// The code `machine` shows on its console is `code`: the node that sends it is let in.
    pub fn say(&self, machine: &str, code: &str) -> Fallible<()> {
        let code = plain(code);
        if code.len() != 8 || !code.bytes().all(|letter| LETTERS.contains(&letter)) {
            return Err(
                "a code is the eight letters and digits the machine shows on its console (there is no 0, 1, I or O \
                        in one)"
                    .into(),
            );
        }
        let mut tokens = self.0.lock().expect("nothing panics holding the tokens");
        tokens.retain(|ticket| ticket.made.elapsed() < TOKEN_LIFE);
        // (Each token made for this card: netboot turned on again gave it a new one, and the machine may have
        // started with the one before. Each still needs the code.)
        let held = tokens.iter_mut().filter_map(|ticket| ticket.held.as_mut());
        let mut there = false;
        for held in held.filter(|held| held.machine == machine) {
            held.code = Some(code.clone());
            there = true;
        }
        match there {
            true => Ok(()),
            false => Err(format!(
                "no machine with the card {machine} is waited for here (it is for an hour)"
            )),
        }
    }

    /// May the node `name` at `from`, which shows `code`, join with `token` now? Why not yet, if not.
    pub fn passes(&self, token: &str, name: &str, from: IpAddr, code: Option<&str>) -> Fallible<()> {
        let wanted = digest(token_parts(token)?.0);
        let mut tokens = self.0.lock().expect("nothing panics holding the tokens");
        let ticket = tokens.iter_mut().find(|ticket| ticket.digest == wanted);
        let Some(held) = ticket.and_then(|ticket| ticket.held.as_mut()) else {
            return Ok(());
        };
        let Some(code) = code else {
            return Err(
                "this machine was installed over the network by a kithd that shows no code: make the boot file \
                        with a kithd as new as the cluster's, or turn netboot on with --unattended"
                    .into(),
            );
        };
        // (Digests are compared: how long that takes says nothing of the code.)
        if held
            .code
            .as_ref()
            .is_some_and(|said| digest(said) == digest(&plain(code)))
        {
            return Ok(());
        }
        let asks = (name.to_string(), from, digest(&plain(code)));
        if !held.asked.contains(&asks) {
            if held.asked.len() >= ASKED {
                held.asked.pop_front();
            }
            held.asked.push_back(asks);
        }
        Err(format!(
            "it waits to be let in: say its code on the node that installed it, kith node netboot --approve {}=CODE",
            held.machine
        ))
    }

    /// The machines waited for.
    pub fn waited_for(&self) -> Vec<Waited> {
        let tokens = self.0.lock().expect("nothing panics holding the tokens");
        let fresh = tokens.iter().filter(|ticket| ticket.made.elapsed() < TOKEN_LIFE);
        let mut all: Vec<Waited> = Vec::new();
        for held in fresh.filter_map(|ticket| ticket.held.as_ref()) {
            // (Once for a card, however many tokens were made for it.)
            let at = all.iter().position(|one| one.machine == held.machine);
            let at = at.unwrap_or_else(|| {
                all.push(Waited {
                    machine: held.machine.clone(),
                    ..Waited::default()
                });
                all.len() - 1
            });
            let said = held.code.as_ref().map(|code| digest(code));
            let one = &mut all[at];
            one.approved |= said.is_some();
            one.shown |= held.asked.iter().any(|(.., code)| said.as_ref() == Some(code));
            for (name, from, _) in &held.asked {
                let who = (name.clone(), *from);
                if !one.asked.contains(&who) {
                    one.asked.push(who);
                }
            }
        }
        all
    }

    /// Whether `token` is good, and then what its maker said of its node; with `spend`, it is
    /// not good again.
    // Digests are compared, so how long the comparison takes says nothing about the secret.
    pub fn good(&self, token: &str, spend: bool) -> Option<Lets> {
        let (secret, ..) = token_parts(token).ok()?;
        let wanted = digest(secret);
        let mut tokens = self.0.lock().expect("nothing panics holding the tokens");
        tokens.retain(|ticket| ticket.made.elapsed() < TOKEN_LIFE);
        let found = tokens.iter().position(|t| t.digest == wanted)?;
        let lets = tokens[found].lets;
        if spend {
            tokens.remove(found);
        }
        Some(lets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (T-1649) Netboot turned on again, for one more machine, gives the first one's card a new token while it
    /// installs with the old one: the code counts for both. One that nobody shows is told apart, and what no
    /// code has in it is refused.
    #[test]
    fn a_held_token_from_before_netboot_was_turned_on_again_takes_the_code_too() {
        let ca = Ca::create().unwrap();
        let tokens = Tokens::default();
        let mint = || tokens.mint(&ca.cert, None, Lets::Control).unwrap();
        let (before, again, other) = (mint(), mint(), mint());
        let from: IpAddr = "192.0.2.7".parse().unwrap();
        let (mac, code) = ("52:54:00:aa:bb:cc", code());
        for (token, card) in [(&before, mac), (&again, mac), (&other, "52:54:00:aa:bb:cd")] {
            tokens.hold(token, card);
        }
        assert!(tokens.passes(&before, "beta", from, Some(&code)).is_err());
        assert!(tokens.say(mac, "0OI1-0OI1").is_err());
        tokens.say(mac, "2222-2222").unwrap();
        let waited = tokens.waited_for();
        assert_eq!(waited.len(), 2, "one for each card");
        assert!(waited[0].approved && !waited[0].shown && !waited[1].approved);
        tokens.say(mac, &code).unwrap();
        assert!(tokens.waited_for()[0].shown);
        for token in [&before, &again] {
            assert_eq!(tokens.passes(token, "beta", from, Some(&code)), Ok(()));
            assert!(tokens.passes(token, "mallory", from, Some("3333-3333")).is_err());
        }
        assert!(
            tokens.passes(&other, "beta", from, Some(&code)).is_err(),
            "another card's"
        );
    }

    /// (T-1649) A token that was sent over the network in the clear lets nobody in by itself: only the node
    /// that shows the code an admin read on the machine's console.
    #[test]
    fn a_held_token_lets_in_only_who_shows_the_code_that_was_said() {
        let ca = Ca::create().unwrap();
        let tokens = Tokens::default();
        let token = tokens.mint(&ca.cert, None, Lets::Control).unwrap();
        let other = tokens.mint(&ca.cert, None, Lets::Control).unwrap();
        let from: IpAddr = "192.0.2.7".parse().unwrap();
        let (mac, code, theirs) = ("52:54:00:aa:bb:cc", code(), code());
        assert!(
            code.len() == 9 && code != theirs && code.as_bytes()[4] == b'-',
            "{code}"
        );
        assert_eq!(
            tokens.passes(&token, "beta", from, None),
            Ok(()),
            "a token nobody held back"
        );
        tokens.hold(&token, mac);
        assert_eq!(tokens.passes(&other, "beta", from, None), Ok(()), "another token");
        // Whoever read it on the wire asks first, and as often as it likes; the machine asks too.
        for n in 0..20 {
            let why = tokens
                .passes(&token, &format!("mallory-{n}"), from, Some(&theirs))
                .unwrap_err();
            assert!(
                why.contains("--approve 52:54:00:aa:bb:cc=CODE") && !why.contains(&theirs),
                "{why}"
            );
        }
        assert!(tokens.passes(&token, "beta", from, Some(&code)).is_err());
        let waited = tokens.waited_for();
        assert_eq!(
            (
                waited.len(),
                &waited[0].machine[..],
                waited[0].approved,
                waited[0].asked.len()
            ),
            (1, mac, false, ASKED)
        );
        assert!(
            tokens
                .passes(&token, "beta", from, None)
                .unwrap_err()
                .contains("--unattended")
        );
        // The code is said for the machine it is of, as a person types it.
        assert!(tokens.say("52:54:00:00:00:01", &code).is_err() && tokens.say(mac, "1234").is_err());
        assert!(tokens.passes(&token, "beta", from, Some(&code)).is_err());
        tokens
            .say(mac, &format!(" {} ", code.to_lowercase().replace('-', " ")))
            .unwrap();
        assert!(tokens.waited_for()[0].approved && tokens.waited_for()[0].shown);
        assert!(tokens.passes(&token, "mallory-1", from, Some(&theirs)).is_err());
        assert_eq!(tokens.passes(&token, "beta", from, Some(&code)), Ok(()));
        // Good once, as every token is; held back, it is still a token.
        assert_eq!(tokens.good(&token, true), Some(Lets::Control));
        assert_eq!(tokens.good(&token, false), None);
        assert!(tokens.say(mac, &code).is_err());
    }

    #[test]
    fn a_node_certificate_names_its_node_and_checks_against_the_ca() {
        let ca = Ca::create().unwrap();
        let (cert, key) = ca.issue("alpha").unwrap();
        let der = certs(&cert).unwrap().remove(0);
        let Some(Subject::Node(name, public, None)) = subject_of(&der) else {
            panic!("a node's certificate");
        };
        assert_eq!((name.as_str(), key_print(&public)), ("alpha", print_of(&cert).unwrap()));
        // One from a join says by which index of the store its Node was there.
        let joined = certs(&ca.issue_born("beta", 41).unwrap().0).unwrap().remove(0);
        assert!(matches!(subject_of(&joined), Some(Subject::Node(name, _, Some(41))) if name == "beta"));

        // An Identity's certificate names it and its key, and no server would be believed with it.
        let (user, _, public) = ca.issue_user("alice").unwrap();
        let user = certs(&user).unwrap().remove(0);
        let Some(Subject::User(name, shown)) = subject_of(&user) else {
            panic!("not a user's certificate")
        };
        assert!(name == "alice" && same_key(&public, &shown));
        let other = ca.issue_user("alice").unwrap().2;
        assert!(!same_key(&other, &shown) && !same_key("not a key", &shown));

        // (T-1407) A certificate for a key the person made: it names the Identity and that key, and
        // a key that is no P-256 public key is refused.
        let theirs = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let theirs = theirs.public_key_pem();
        let made = certs(&ca.issue_user_key("bob", &theirs).unwrap()).unwrap().remove(0);
        let Some(Subject::User(name, shown)) = subject_of(&made) else {
            panic!("not a user's certificate")
        };
        assert!(name == "bob" && same_key(&theirs, &shown));
        assert!(ca.issue_user_key("bob", "not a key").is_err());
        // (Checked before a claim spends its token, so the same check is made on its own.)
        assert!(Ca::check_user_key(&theirs).is_ok());
        assert!(Ca::check_user_key("not a key").is_err());
        let p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        assert!(
            Ca::check_user_key(&p384.public_key_pem()).is_err(),
            "a P-384 key is not a P-256 one"
        );

        let me = Identity {
            name: "alpha".into(),
            ca: ca.cert.clone(),
            cert,
            key,
        };
        server_config(&me).unwrap();
        client_config(&ca.cert, Some(Live::new(&me).unwrap()), None).unwrap();
        // The cluster's verifier takes it for `kith`; another cluster's CA does not.
        let verify = |trusted: &str| {
            let verifier = WebPkiServerVerifier::builder_with_provider(roots(trusted).unwrap(), provider());
            let dialled = ServerName::try_from("10.0.0.7").unwrap();
            AnyNode(verifier.build().unwrap(), None).verify_server_cert(&der, &[], &dialled, &[], UnixTime::now())
        };
        assert!(verify(&ca.cert).is_ok());
        let verifier = WebPkiServerVerifier::builder_with_provider(roots(&ca.cert).unwrap(), provider());
        let dialled = ServerName::try_from("kith").unwrap();
        let as_server =
            AnyNode(verifier.build().unwrap(), None).verify_server_cert(&user, &[], &dialled, &[], UnixTime::now());
        assert!(as_server.is_err());
        assert!(verify(&Ca::create().unwrap().cert).is_err());

        // Two CAs in one text are not a CA: the second would be trusted unpinned.
        let two = format!("{}{}", ca.cert, Ca::create().unwrap().cert);
        assert!(fingerprint(&two).is_err() && client_config(&two, None, None).is_err());

        assert!(ca.issue("Not A Name").is_err());
        assert!(valid_name("-x").is_err() && valid_name("").is_err() && valid_name("node-1").is_ok());
    }

    #[test]
    fn a_workload_certificate_is_for_a_key_the_ca_never_saw_and_lasts_two_hours() {
        use rcgen::PublicKeyData;
        let ca = Ca::create().unwrap();
        // The node makes the key; the CA holder is sent its public half alone.
        let key = KeyPair::generate().unwrap();
        let public = key.subject_public_key_info();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let cert = ca
            .issue_workload("reader", ("web", "proxy"), "beta", &public, now)
            .unwrap();
        let der = certs(&cert).unwrap().remove(0);
        let end = webpki::EndEntityCert::try_from(&der).unwrap();
        assert_eq!(end.subject_public_key_info().as_ref(), public.as_slice());
        let names: Vec<_> = end.valid_dns_names().collect();
        assert_eq!(names, ["reader.runs.kith", "proxy.web.workload.kith", "beta.on.kith"]);
        let subject = Subject::Workload {
            identity: "reader".into(),
            namespace: "web".into(),
            name: "proxy".into(),
            node: "beta".into(),
        };
        assert_eq!(subject_of(&der), Some(subject));
        // It names no node and no Identity the way their own certificates do: a kithd that
        // knows no Workload's certificate reads no subject in it.
        assert!(
            !names
                .iter()
                .any(|name| name.ends_with(NODE_SUFFIX) || name.ends_with(USER_SUFFIX) || *name == ANY_NODE)
        );

        // The cluster takes it from a client for two hours, and not after.
        let verifier = WebPkiClientVerifier::builder_with_provider(roots(&ca.cert).unwrap(), provider())
            .build()
            .unwrap();
        let at = |secs| verifier.verify_client_cert(&der, &[], UnixTime::since_unix_epoch(Duration::from_secs(secs)));
        assert!(at(now + 60).is_ok() && at(now + 7100).is_ok());
        assert!(at(now + 7300).is_err());

        // A P-256 key, whole, and names that can be named.
        assert!(
            ca.issue_workload("reader", ("web", "proxy"), "beta", &public[1..], now)
                .is_err()
        );
        assert!(
            ca.issue_workload(
                "reader",
                ("web", "proxy"),
                "beta",
                &[public.clone(), vec![0]].concat(),
                now
            )
            .is_err()
        );
        assert!(
            ca.issue_workload("Reader", ("web", "proxy"), "beta", &public, now)
                .is_err()
        );
        assert!(
            ca.issue_workload("reader", ("web", "a.b"), "beta", &public, now)
                .is_err()
        );
    }

    #[test]
    fn identities_survive_a_restart() {
        let dir = crate::scratch::Scratch::new("kith-pki");
        assert!(load(&dir).unwrap().is_none());
        let ca = Ca::create().unwrap();
        let (cert, key) = ca.issue("alpha").unwrap();
        let me = Identity {
            name: "alpha".into(),
            ca: ca.cert.clone(),
            cert,
            key,
        };
        save(&dir, &me, Some(&ca)).unwrap();
        let (loaded, loaded_ca) = load(&dir).unwrap().unwrap();
        assert_eq!((loaded.name, loaded.cert), (me.name, me.cert));
        // The reloaded CA key still signs certificates the old CA certificate vouches for.
        let (cert, _) = loaded_ca.unwrap().issue("beta").unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(roots(&ca.cert).unwrap(), provider());
        let verified = AnyNode(verifier.build().unwrap(), None).verify_server_cert(
            &certs(&cert).unwrap()[0],
            &[],
            &ServerName::try_from("x").unwrap(),
            &[],
            UnixTime::now(),
        );
        assert!(verified.is_ok());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("ca.key")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn tokens_are_good_once() {
        let ca = Ca::create().unwrap();
        let tokens = Tokens::default();
        let token = tokens.mint(&ca.cert, None, Lets::Control).unwrap();
        assert_eq!(token_parts(&token).unwrap().1, fingerprint(&ca.cert).unwrap());
        assert_eq!(token_parts(&token).unwrap().2, None);
        assert_eq!(tokens.good("kith1.nope.nope", true), None);
        let other = tokens
            .mint(&ca.cert, None, Lets::Control)
            .unwrap()
            .replace("kith1.", "kith1.0");
        assert_eq!(tokens.good(&other, true), None);
        assert_eq!(tokens.good(&token, false), Some(Lets::Control));
        assert_eq!(tokens.good(&token, true), Some(Lets::Control));
        assert_eq!(tokens.good(&token, true), None);
        // What its node is is what its maker said, kept here and not in the token.
        for lets in [Lets::Worker, Lets::WorkerIngress] {
            let worker = tokens.mint(&ca.cert, None, lets).unwrap();
            assert_eq!(tokens.good(&worker, true), Some(lets));
        }
        // One that names its maker: the name and key print come back, and it is good as well.
        let (cert, key) = ca.issue("node-1").unwrap();
        let print = print_of(&cert).unwrap();
        let me = Identity {
            name: "node-1".into(),
            ca: ca.cert.clone(),
            cert,
            key,
        };
        let named = tokens.mint(&ca.cert, Some(&me), Lets::Control).unwrap();
        assert_eq!(token_parts(&named).unwrap().2, Some(("node-1", print.as_str())));
        // A maker part that is not a key print and a name is no token.
        let (head, _) = named.rsplit_once('.').unwrap();
        let (three, _) = head.rsplit_once('.').unwrap();
        for bad in [
            format!("{head}.Node"),
            format!("{head}."),
            format!("{three}.ab.node-1"),
            // (An uppercased print would never match the lowercase one it is compared with.)
            format!("{three}.{}.node-1", print.to_uppercase()),
            head.to_string(),
        ] {
            assert!(token_parts(&bad).is_err(), "{bad}");
        }
        assert_eq!(tokens.good(&named, true), Some(Lets::Control));
    }

    #[test]
    fn whole_write_replaces_the_file_and_leaves_no_temp_file() {
        let dir = crate::scratch::Scratch::new("kith-whole-pki");
        let path = dir.join("marker.json");
        // A torn file from before is replaced whole.
        std::fs::write(&path, r#"{"version":"2"#).unwrap();
        write_whole(&path, br#"{"version":"3"}"#).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), br#"{"version":"3"}"#);
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from("marker.json")]);
        // Into a directory that is not there: an error, and nothing made.
        assert!(write_whole(&dir.join("gone/marker.json"), b"x").is_err());
    }

    /// Does `der`, shown for `host` at `at` (seconds since 1970), verify against the trusted `root`?
    fn verifies(root: &str, der: &CertificateDer<'_>, host: &str, at: u64) -> bool {
        let verifier = WebPkiServerVerifier::builder_with_provider(roots(root).unwrap(), provider());
        let name = ServerName::try_from(host.to_string()).unwrap();
        let at = UnixTime::since_unix_epoch(Duration::from_secs(at));
        verifier
            .build()
            .unwrap()
            .verify_server_cert(der, &[], &name, &[], at)
            .is_ok()
    }

    /// The LAN CA signs a server certificate for a LAN name, for the life asked and no longer: a
    /// client that trusts the LAN CA takes it for that name only, in that time only, and the
    /// cluster's own root, which the mesh and every Workload trust, does not vouch for it. It is no
    /// node's, no Identity's, and the names the LAN CA must not vouch for (the cluster's own, a
    /// wildcard, an address, a name outside the LAN domains) are not signed.
    #[test]
    fn pki_issue_host_signs_a_server_certificate_for_the_name_for_the_life_asked() {
        let ca = Ca::create().unwrap();
        let lan = ca.lan(&[]).unwrap();
        let (now, life) = (1_900_000_000, Duration::from_secs(600));
        let (cert, key) = lan.issue_host("nas.home.lan", now, life).unwrap();
        certified(&cert, &key, "nas.home.lan").unwrap();
        let der = certs(&cert).unwrap().remove(0);
        assert!(
            subject_of(&der).is_none(),
            "a host's certificate names no node, Identity or Workload"
        );
        // Good for its name, from a minute before it was made until the life is out.
        assert!(verifies(&lan.cert, &der, "nas.home.lan", now));
        assert!(verifies(&lan.cert, &der, "nas.home.lan", now - 30));
        assert!(verifies(&lan.cert, &der, "nas.home.lan", now + 599));
        assert!(!verifies(&lan.cert, &der, "nas.home.lan", now + 601));
        assert!(!verifies(&lan.cert, &der, "nas.home.lan", now - 3600));
        // For no other name, and by no other CA: not the cluster's root either.
        assert!(!verifies(&lan.cert, &der, "other.home.lan", now));
        assert!(!verifies(&ca.cert, &der, "nas.home.lan", now));
        assert!(!verifies(&Ca::create().unwrap().cert, &der, "nas.home.lan", now));
        assert_ne!(lan.cert, ca.cert);
        // Never as a client or as a CA of its own: a server certificate and nothing more.
        let as_client = WebPkiClientVerifier::builder_with_provider(roots(&lan.cert).unwrap(), provider());
        let at = UnixTime::since_unix_epoch(Duration::from_secs(now));
        assert!(as_client.build().unwrap().verify_client_cert(&der, &[], at).is_err());
        for refused in [
            "*.home.lan",
            "kith",
            "x.node.kith",
            "a.kith",
            "10.0.0.7",
            "Nas.home.lan",
            "a_b.lan",
            "-a.lan",
            "a..lan",
            "",
            "nas",
            "nas.example.com",
            "a.cluster.local",
            "cluster.local",
        ] {
            assert!(lan.issue_host(refused, now, life).is_err(), "{refused:?} is signed");
        }
        assert!(lan.issue_host("nas.home.arpa", now, life).is_ok());
        assert!(lan.issue_host("a.b.internal", now, life).is_ok());
        assert!(lan.issue_host("printer.local", now, life).is_ok());
        assert!(
            lan.issue_host("nas.lan", now, Duration::from_secs(91 * 86_400))
                .is_err()
        );
    }

    /// What a phone is given is the LAN CA's certificate, and it holds the CA to the cluster's LAN
    /// domains by X.509 name constraints: a certificate the LAN CA's own key signed for another
    /// name does not verify, whoever signed it, and neither does one for the cluster's own zones.
    #[test]
    fn the_lan_ca_certificate_carries_the_name_constraints_of_the_lan_domains() {
        let ca = Ca::create().unwrap();
        let (now, life) = (1_900_000_000, Duration::from_secs(600));
        let lan = ca.lan(&[]).unwrap();
        assert!(!lan.cert.contains("PRIVATE KEY"));
        let signed = |lan: &LanCa, host: &str| {
            let (cert, _) = lan.sign_host(host, now, life).unwrap();
            certs(&cert).unwrap().remove(0)
        };
        for host in ["nas.home.arpa", "nas.lan", "a.b.internal", "printer.local", "lan"] {
            assert!(verifies(&lan.cert, &signed(&lan, host), host, now), "{host}");
        }
        for host in [
            "www.example.com",
            "nas.lan.example.com",
            "nas.kith",
            "x.node.kith",
            "kith",
            "nas.cluster.local",
            "cluster.local",
            "xlan",
        ] {
            assert!(!verifies(&lan.cert, &signed(&lan, host), host, now), "{host}");
        }
        // The domains are the Cluster's: asked for others, the same key signs under those.
        let home = ca.lan(&["Home.Arpa".to_string()]).unwrap();
        assert_ne!(home.cert, lan.cert);
        assert!(verifies(
            &home.cert,
            &signed(&home, "nas.home.arpa"),
            "nas.home.arpa",
            now
        ));
        assert!(!verifies(&home.cert, &signed(&home, "nas.lan"), "nas.lan", now));
        assert!(home.issue_host("nas.lan", now, life).is_err());
        assert!(home.issue_host("nas.home.arpa", now, life).is_ok());
        // The same domains in any order or case are the same CA.
        let again = ca.lan(&["home.arpa".to_string()]).unwrap();
        assert!(Arc::ptr_eq(&home, &again));
    }

    /// The LAN CA is made once, with a key that stays in the node's PKI directory (read by the
    /// owner only) and a certificate that is what it was when the node starts again: what was
    /// exported keeps being the CA.
    #[test]
    fn the_lan_ca_is_kept_beside_the_cluster_ca_key_and_survives_a_restart() {
        let dir = crate::scratch::Scratch::new("kith-lan-ca");
        let made = Ca::create().unwrap().keep_in(&dir);
        let first = made.lan(&[]).unwrap();
        let mode = |file: &str| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(dir.join(file)).unwrap().permissions().mode() & 0o777
        };
        assert_eq!((mode("lan-ca.key"), mode("lan-ca.crt")), (0o600, 0o600));
        let restarted = Ca::create().unwrap().keep_in(&dir);
        let second = restarted.lan(&[]).unwrap();
        assert_eq!(first.cert, second.cert);
        let (now, life) = (1_900_000_000, Duration::from_secs(600));
        let (cert, _) = first.issue_host("nas.lan", now, life).unwrap();
        let der = certs(&cert).unwrap().remove(0);
        assert!(verifies(&second.cert, &der, "nas.lan", now));
        // Other domains: the certificate is made again, for the same key.
        let other = restarted.lan(&["home.arpa".to_string()]).unwrap();
        assert_ne!(other.cert, first.cert);
        let (cert, _) = other.issue_host("nas.home.arpa", now, life).unwrap();
        let der = certs(&cert).unwrap().remove(0);
        assert!(verifies(&other.cert, &der, "nas.home.arpa", now));
        // (Same key: what the first made for `lan` is no longer vouched for by the new certificate.)
        let (cert, _) = first.issue_host("nas.lan", now, life).unwrap();
        assert!(!verifies(&other.cert, &certs(&cert).unwrap().remove(0), "nas.lan", now));
        let again = Ca::create()
            .unwrap()
            .keep_in(&dir)
            .lan(&["home.arpa".to_string()])
            .unwrap();
        assert_eq!(again.cert, other.cert);
    }

    /// A key file that is there but cannot be read is an error, not "no key": a new key made over
    /// it would be the end of the CA every device was given.
    #[test]
    fn an_unreadable_lan_ca_key_is_an_error_and_is_not_made_again() {
        let dir = crate::scratch::Scratch::new("kith-lan-ca-unreadable");
        // A directory in its place: reading it fails with EISDIR (whoever runs the test), not NotFound.
        std::fs::create_dir_all(dir.join("lan-ca.key")).unwrap();
        let ca = Ca::create().unwrap().keep_in(&dir);
        assert!(ca.lan(&[]).is_err());
        assert!(dir.join("lan-ca.key").is_dir(), "the key's place is left as it was");
        assert!(!dir.join("lan-ca.crt").exists());
        assert!(!dir.join("lan-ca.domains").exists());
    }

    /// The certificate made again for other domains is another certificate to a device (another
    /// serial: a browser refuses to import a second one with the same issuer and serial), and a
    /// key that was read is not written again.
    #[test]
    fn another_set_of_domains_makes_a_certificate_with_another_serial() {
        // Certificate ::= SEQUENCE { tbs SEQUENCE { [0] version, INTEGER serial, .. }, .. }
        let serial = |cert: &str| {
            let der = certs(cert).unwrap().remove(0);
            let content = |der: &[u8]| -> (u8, Vec<u8>, usize) {
                let (len, head) = match der[1] {
                    n @ 0..=0x7f => (n as usize, 2),
                    n => (
                        der[2..2 + (n & 0x7f) as usize]
                            .iter()
                            .fold(0, |l, b| l << 8 | *b as usize),
                        2 + (n & 0x7f) as usize,
                    ),
                };
                (der[0], der[head..head + len].to_vec(), head + len)
            };
            let (tag, outer, _) = content(&der);
            assert_eq!(tag, 0x30);
            let (_, tbs, _) = content(&outer);
            let (tag, _, skip) = content(&tbs); // the version
            assert_eq!(tag, 0xa0);
            let (tag, serial, _) = content(&tbs[skip..]);
            assert_eq!(tag, 0x02);
            serial
        };
        let dir = crate::scratch::Scratch::new("kith-lan-ca-serial");
        let ca = Ca::create().unwrap().keep_in(&dir);
        let lan = ca.lan(&[]).unwrap();
        let home = ca.lan(&["home.arpa".to_string()]).unwrap();
        assert_ne!(serial(&lan.cert), serial(&home.cert));
        assert!(serial(&home.cert).len() <= 20 && serial(&home.cert)[0] & 0x80 == 0);
        // The same domains, the same serial: made again from the files.
        let key = std::fs::read(dir.join("lan-ca.key")).unwrap();
        let modified = std::fs::metadata(dir.join("lan-ca.key")).unwrap().modified().unwrap();
        let again = Ca::create()
            .unwrap()
            .keep_in(&dir)
            .lan(&["home.arpa".to_string()])
            .unwrap();
        assert_eq!(serial(&again.cert), serial(&home.cert));
        let other = Ca::create().unwrap().keep_in(&dir).lan(&["lan".to_string()]).unwrap();
        assert_ne!(serial(&other.cert), serial(&home.cert));
        assert_eq!(std::fs::read(dir.join("lan-ca.key")).unwrap(), key);
        assert_eq!(
            std::fs::metadata(dir.join("lan-ca.key")).unwrap().modified().unwrap(),
            modified
        );
        assert!(!dir.join("lan-ca.new").exists());
    }

    /// A certificate is good at a node whose clock is most of an hour behind the one that made it, and ends when it
    /// did. One that is made again by its dates is not due from the start, however short it is.
    #[test]
    fn a_certificate_begins_an_hour_before_it_is_made() {
        let ca = Ca::create().unwrap();
        let (now, day) = (1_900_000_000, 86_400);
        let dates = |pem: &str| validity(&certs(pem).unwrap()[0]).unwrap();
        let (cert, _) = ca.issue("b").unwrap();
        let Some(Subject::Node(_, public, _)) = subject_of(&certs(&cert).unwrap()[0]) else {
            panic!("a node's certificate");
        };
        let workload = ca
            .issue_workload("reader", ("web", "proxy"), "b", &public, now)
            .unwrap();
        assert_eq!(dates(&workload), (now - 3600, now + 7200));
        let verifier = WebPkiClientVerifier::builder_with_provider(roots(&ca.cert).unwrap(), provider());
        let verifier = verifier.build().unwrap();
        let good = |at| {
            let at = UnixTime::since_unix_epoch(Duration::from_secs(at));
            verifier
                .verify_client_cert(&certs(&workload).unwrap()[0], &[], at)
                .is_ok()
        };
        assert!(good(now - 3500) && good(now + 7100) && !good(now - 3700) && !good(now + 7300));
        let lan = ca.lan(&[]).unwrap();
        for (life, before) in [
            (30 * day, 3600),
            (90 * day, 3600),
            (day / 2, 3600),
            (3600, 360),
            (600, 60),
        ] {
            let (host, _) = lan.issue_host("nas.home.arpa", now, Duration::from_secs(life)).unwrap();
            let (from, to) = dates(&host);
            assert_eq!((from, to), (now - before, now + life));
            let due = crate::ingress::due;
            assert!(!due(from, to, now) && !due(from, to, now + life / 2), "{life}");
        }
        for (life, before) in [(15 * day, 3600), (day / 2, 3600), (3600, 360), (600, 60)] {
            let node = ca
                .renew_node("b", None, &public, now, Duration::from_secs(life))
                .unwrap();
            let (from, to) = dates(&node);
            assert_eq!((from, to), (now - before, now + life));
            assert!(
                !renewal_due(from, to, now) && !renewal_due(from, to, now + life / 5),
                "{life}"
            );
        }
    }

    /// The LAN CA vouches for no address (name constraints do not hold an IP SAN to a DNS
    /// subtree), and a name longer than a Common Name may be still gets its certificate.
    #[test]
    fn the_lan_ca_signs_no_address_and_a_long_name_gets_no_common_name() {
        let ca = Ca::create().unwrap();
        let lan = ca.lan(&[]).unwrap();
        let (now, life) = (1_900_000_000, Duration::from_secs(600));
        let mut params = CertificateParams::new(vec!["10.0.0.7".to_string(), "fd00::7".to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now - 60);
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now + 600);
        let key = KeyPair::generate().unwrap();
        let issuer = Issuer::new(lan_ca_params(&lan.domains), &lan.key);
        let der = certs(&params.signed_by(&key, &issuer).unwrap().pem())
            .unwrap()
            .remove(0);
        for address in ["10.0.0.7", "fd00::7"] {
            let verifier = WebPkiServerVerifier::builder_with_provider(roots(&lan.cert).unwrap(), provider());
            let name = ServerName::try_from(address).unwrap();
            let at = UnixTime::since_unix_epoch(Duration::from_secs(now));
            assert!(
                verifier
                    .build()
                    .unwrap()
                    .verify_server_cert(&der, &[], &name, &[], at)
                    .is_err(),
                "{address}"
            );
        }
        // 81 characters, under the 253 a name may be: a Common Name stops at 64.
        let long = format!("{}.{}.lan", "a".repeat(38), "b".repeat(38));
        assert!(long.len() > 64);
        let (cert, key) = lan.issue_host(&long, now, life).unwrap();
        certified(&cert, &key, &long).unwrap();
        assert!(verifies(&lan.cert, &certs(&cert).unwrap().remove(0), &long, now));
    }

    fn secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
    }

    #[test]
    fn a_certificate_is_due_for_renewal_with_a_third_of_its_life_over() {
        let (day, year) = (24 * 3600u64, 365 * 24 * 3600u64);
        let (from, to) = (1_000_000_000u64, 1_000_000_000 + NODE_LIFE.as_secs());
        assert_eq!(NODE_LIFE.as_secs(), 15 * day);
        assert!(!renewal_due(from, to, from));
        assert!(!renewal_due(from, to, to - 11 * day));
        assert!(renewal_due(from, to, to - 9 * day));
        // One that ended is due too, and no less so for being far past.
        assert!(renewal_due(from, to, to + 1) && renewal_due(from, to, to + 100 * year));
        // A short life is judged by its own: a third of an hour is twenty minutes.
        assert!(!renewal_due(0, 3600, 1100) && renewal_due(0, 3600, 1300));
        // One of ten years, as all were, is due at once: whether it began in 1975 or when it was made.
        assert!(renewal_due(0, 50 * year, 40 * year) && renewal_due(from, from + 10 * year, from));
        // (A signer's clock a few hours ahead does not make one of days a long one.)
        assert!(!renewal_due(from, to, from - 6 * 3600));
    }

    /// A node's certificate that has ended, or that has not begun by a clock that is behind, still proves
    /// whose key it is: as a client's always (each request then asks more, `cluster::late`), as a server's
    /// where the call is pinned to that very key. A user's ends when it says; so does anyone's of another CA.
    #[test]
    fn late_a_nodes_certificate_is_known_out_of_its_time_and_a_users_is_not() {
        let (ca, other) = (Ca::create().unwrap(), Ca::create().unwrap());
        let now = secs();
        let made = |ca: &Ca| {
            let (cert, _) = ca.issue("b").unwrap();
            let Some(Subject::Node(_, public, _)) = subject_of(&certs(&cert).unwrap()[0]) else {
                panic!("a node's certificate");
            };
            let short = ca.renew_node("b", None, &public, now, NODE_LIFE).unwrap();
            certs(&short).unwrap().remove(0)
        };
        let (cert, foreign) = (made(&ca), made(&other));
        let (user, _, _) = ca.issue_user("alice").unwrap();
        let user = certs(&user).unwrap().remove(0);
        let clients = WebPkiClientVerifier::builder_with_provider(roots(&ca.cert).unwrap(), provider());
        let clients = clients.build().unwrap();
        // (In a handshake only where its Node stands here with that key.)
        let stands: Revoked = Arc::new(|cert| matches!(subject_of(cert), Some(Subject::Node(name, ..)) if name == "b"));
        let strict = Refusing(clients.clone(), None, Some(Arc::new(|_| false)));
        let clients = Refusing(clients, None, Some(stands));
        let year = 365 * 24 * 3600;
        let at = |secs| UnixTime::since_unix_epoch(Duration::from_secs(secs));
        for clock in [now, now + year, now - 20 * year] {
            assert!(clients.verify_client_cert(&cert, &[], at(clock)).is_ok(), "{clock}");
            assert!(clients.verify_client_cert(&foreign, &[], at(clock)).is_err());
            assert_eq!(
                strict.verify_client_cert(&cert, &[], at(clock)).is_ok(),
                clock == now,
                "{clock}"
            );
            let late = matches!(shown_at(&cert, clock), Some(Subject::Late { node, ended: true })
                if Some(&*node) == subject_of(&cert).as_ref());
            assert_eq!(late, clock != now, "{clock}");
        }
        assert!(clients.verify_client_cert(&user, &[], at(now)).is_ok());
        assert!(clients.verify_client_cert(&user, &[], at(now + 20 * year)).is_err());
        assert!(matches!(shown_at(&user, now + 20 * year), Some(Subject::User(..))));

        let server = |print: Option<Option<String>>, cert: &CertificateDer<'_>, clock| {
            let held = print.map(|print| (Who::Name("b".into()), print));
            let verifier = WebPkiServerVerifier::builder_with_provider(roots(&ca.cert).unwrap(), provider());
            let name = ServerName::try_from("127.0.0.1").unwrap();
            AnyNode(verifier.build().unwrap(), held).verify_server_cert(cert, &[], &name, &[], at(clock))
        };
        let Some(Subject::Node(_, key, _)) = subject_of(&cert) else {
            panic!("a node's certificate");
        };
        let print = Some(key_print(&key));
        // What it shows as a server is good for a year and more to who knows only the CA, within what every
        // browser takes, and proves nothing of a client, however late or early.
        let serving = certs(&ca.serving_node("b", None, &key, now).unwrap())
            .unwrap()
            .remove(0);
        assert_eq!(subject_of(&serving), subject_of(&cert));
        let (from, to) = validity(&serving).unwrap();
        assert!(to - from < 825 * 24 * 3600);
        assert!(server(None, &serving, now).is_ok() && server(None, &serving, now + year).is_ok());
        assert!(server(None, &serving, now + 2 * year).is_err());
        for clock in [now, now + year, now + 2 * year] {
            assert!(clients.verify_client_cert(&serving, &[], at(clock)).is_err(), "{clock}");
        }
        for clock in [now, now + year, now - 20 * year] {
            assert!(server(Some(print.clone()), &cert, clock).is_ok(), "{clock}");
            assert!(server(Some(Some("another".into())), &cert, clock).is_err());
            assert!(server(Some(print.clone()), &foreign, clock).is_err());
            // Known by a name alone, or by nothing: its dates are all there is.
            assert_eq!(server(Some(None), &cert, clock).is_ok(), clock == now);
            assert_eq!(server(None, &cert, clock).is_ok(), clock == now);
        }
    }

    #[test]
    fn a_certificates_dates_are_read_from_it() {
        let ca = Ca::create().unwrap();
        let (cert, _) = ca.issue("alpha").unwrap();
        let der = certs(&cert).unwrap().remove(0);
        let (from, to) = validity(&der).unwrap();
        let (now, year) = (secs(), 365 * 24 * 3600);
        assert!(from < now && to > now + 9 * year && to < now + 11 * year, "{from} {to}");
        // To the second, in a year before 2050 (UTCTime) and after (GeneralizedTime) alike.
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["x.node.kith".into()]).unwrap();
        for (year, at) in [(2031, 1_924_992_000), (2051, 2_556_144_000)] {
            params.not_before = rcgen::date_time_ymd(year, 1, 1);
            params.not_after = rcgen::date_time_ymd(year + 1, 1, 1);
            let der = params.clone().self_signed(&key).unwrap();
            let (from, to) = validity(der.der()).unwrap();
            assert_eq!((from, to), (at, at + 365 * 24 * 3600), "{year}");
        }
        assert_eq!(validity(&CertificateDer::from(vec![0x30, 0x00])), None);
        assert_eq!(validity(&CertificateDer::from(Vec::new())), None);
    }

    #[test]
    fn a_node_certificate_is_made_again_for_the_same_key_name_and_birth() {
        let ca = Ca::create().unwrap();
        let (cert, _) = ca.issue_born("beta", 41).unwrap();
        let der = certs(&cert).unwrap().remove(0);
        let Some(Subject::Node(name, public, born)) = subject_of(&der) else {
            panic!("a node's certificate");
        };
        let now = secs();
        let again = ca
            .renew_node(&name, born, &public, now, Duration::from_secs(600))
            .unwrap();
        let new = certs(&again).unwrap().remove(0);
        assert_eq!(subject_of(&new), subject_of(&der));
        assert_eq!(print_of(&again).unwrap(), print_of(&cert).unwrap());
        // A minute before, for a clock behind; and the life it was asked for.
        assert_eq!(validity(&new), Some((now - 60, now + 600)));
        // Good as a node's, to the same checks: for a server and as a client, for its life only.
        let verifier = WebPkiClientVerifier::builder_with_provider(roots(&ca.cert).unwrap(), provider())
            .build()
            .unwrap();
        let at = |secs| verifier.verify_client_cert(&new, &[], UnixTime::since_unix_epoch(Duration::from_secs(secs)));
        assert!(at(now + 300).is_ok() && at(now + 700).is_err());
        let end = webpki::EndEntityCert::try_from(&new).unwrap();
        let named: Vec<_> = end.valid_dns_names().collect();
        assert_eq!(named, ["beta.node.kith", "kith", "41.born.kith"]);
        // A P-256 key, whole, and a name that can be named.
        let life = Duration::from_secs(60);
        assert!(ca.renew_node("beta", None, &public[1..], now, life).is_err());
        assert!(ca.renew_node("Beta", None, &public, now, life).is_err());
    }

    /// A handshake in memory between `server` and `client`: the certificate the server was
    /// shown (or why it refused), and the one the client was.
    async fn shake(
        server: Arc<ServerConfig>,
        client: ClientConfig,
    ) -> (
        Result<Option<CertificateDer<'static>>, String>,
        Option<CertificateDer<'static>>,
    ) {
        let (near, far) = tokio::io::duplex(1 << 16);
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        // (Each keeps its end open until both are done: the server writes after the client is through.)
        let serving = async {
            let stream = acceptor.accept(far).await.map_err(|e| e.to_string())?;
            Ok((
                stream.get_ref().1.peer_certificates().and_then(|c| c.first().cloned()),
                stream,
            ))
        };
        let calling = async {
            let stream = connector
                .connect(ServerName::try_from("kith").unwrap(), near)
                .await
                .ok()?;
            Some((stream.get_ref().1.peer_certificates()?.first().cloned(), stream))
        };
        let (served, called) = tokio::join!(serving, calling);
        (served.map(|(cert, _)| cert), called.and_then(|(cert, _)| cert))
    }

    /// A client that was let in and is revoked after is refused on its next connection, though it
    /// holds the session of the first to resume: a server that kept sessions would take the
    /// certificate back from the session and not ask `Revoked` again.
    #[tokio::test]
    async fn a_revoked_certificate_cannot_resume_a_session() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let ca = Ca::create().unwrap();
        let identity = |name: &str| {
            let (cert, key) = ca.issue(name).unwrap();
            Identity {
                name: name.into(),
                ca: ca.cert.clone(),
                cert,
                key,
            }
        };
        let (a, b) = (identity("a"), identity("b"));
        let gone = Arc::new(AtomicBool::new(false));
        let flag = gone.clone();
        let revoked: Revoked = Arc::new(move |_| flag.load(Ordering::SeqCst));
        let server = served(&a.ca, Live::new(&a).unwrap(), Some(revoked)).unwrap();
        // (One configuration for both: it is what keeps the session between the connections.)
        let client = Arc::new(client_config(&b.ca, Some(Live::new(&b).unwrap()), None).unwrap());
        let connect = || async {
            let (near, far) = tokio::io::duplex(1 << 16);
            let acceptor = tokio_rustls::TlsAcceptor::from(server.clone());
            let connector = tokio_rustls::TlsConnector::from(client.clone());
            let serving = async {
                let mut stream = acceptor.accept(far).await.map_err(|e| e.to_string())?;
                stream.write_all(b"x").await.map_err(|e| e.to_string())?;
                stream.flush().await.map_err(|e| e.to_string())?;
                drop(stream.read_to_end(&mut Vec::new()).await);
                Ok::<(), String>(())
            };
            let calling = async {
                let name = ServerName::try_from("kith").unwrap();
                let mut stream = connector.connect(name, near).await.map_err(|e| e.to_string())?;
                // (The session comes with what the server sends after the handshake.)
                stream.read_exact(&mut [0u8; 1]).await.map_err(|e| e.to_string())?;
                stream.shutdown().await.map_err(|e| e.to_string())
            };
            tokio::join!(serving, calling)
        };
        let (served, called) = connect().await;
        assert_eq!((served, called), (Ok(()), Ok(())));
        gone.store(true, Ordering::SeqCst);
        let (served, _) = connect().await;
        let said = served.unwrap_err();
        assert!(said.contains("Revoked"), "{said}");
    }

    /// The file that holds a certificate is made private, as the key beside it is, whatever the umask.
    #[test]
    fn write_whole_makes_a_private_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::scratch::Scratch::new("kithd-whole-mode");
        let path = dir.join("node.crt");
        write_whole(&path, b"x").unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn a_revoked_certificate_is_refused_in_the_handshake_not_only_per_request() {
        let ca = Ca::create().unwrap();
        let identity = |name: &str| {
            let (cert, key) = ca.issue(name).unwrap();
            Identity {
                name: name.into(),
                ca: ca.cert.clone(),
                cert,
                key,
            }
        };
        let (a, b, gone) = (identity("a"), identity("b"), identity("gone"));
        // What the node says is revoked: the node `gone`, and the Identity `mallory`.
        let revoked: Revoked = Arc::new(|cert| match subject_of(cert) {
            Some(Subject::Node(name, ..)) => name == "gone",
            Some(Subject::User(name, ..)) => name == "mallory",
            _ => false,
        });
        let server = served(&a.ca, Live::new(&a).unwrap(), Some(revoked)).unwrap();
        let call = |me: &Identity| client_config(&me.ca, Some(Live::new(me).unwrap()), None).unwrap();

        let (heard, _) = shake(server.clone(), call(&b)).await;
        assert_eq!(
            heard.unwrap().map(|c| key_print(&c)),
            Some(key_print(&certs(&b.cert).unwrap()[0]))
        );
        let (heard, _) = shake(server.clone(), call(&gone)).await;
        let said = heard.unwrap_err();
        assert!(said.contains("Revoked"), "{said}");

        let user = |name: &str| {
            let (cert, key, _) = ca.issue_user(name).unwrap();
            Identity {
                name: name.into(),
                ca: ca.cert.clone(),
                cert,
                key,
            }
        };
        assert!(shake(server.clone(), call(&user("alice"))).await.0.is_ok());
        assert!(shake(server.clone(), call(&user("mallory"))).await.0.is_err());
        // One with no certificate at all still comes in (to join), and a stranger's is no better.
        let bare = client_config(&a.ca, None, None).unwrap();
        assert!(shake(server, bare).await.0.unwrap().is_none());
        let other = Ca::create().unwrap().issue("b").unwrap();
        let stranger = Identity {
            name: "b".into(),
            ca: a.ca.clone(),
            cert: other.0,
            key: other.1,
        };
        let server = served(&a.ca, Live::new(&a).unwrap(), None).unwrap();
        assert!(shake(server, call(&stranger)).await.0.is_err());
    }

    #[tokio::test]
    async fn a_renewed_certificate_is_shown_by_server_and_client_alike_with_no_restart() {
        let ca = Ca::create().unwrap();
        let (cert, key) = ca.issue("b").unwrap();
        let der = certs(&cert).unwrap().remove(0);
        let Some(Subject::Node(_, public, _)) = subject_of(&der) else {
            panic!("a node's certificate");
        };
        // One an hour old with ten minutes left: the kind a node renews.
        let now = secs();
        let short = ca
            .renew_node("b", None, &public, now - 3540, Duration::from_secs(4140))
            .unwrap();
        let b = Identity {
            name: "b".into(),
            ca: ca.cert.clone(),
            cert: short.clone(),
            key: key.clone(),
        };
        let (a_cert, a_key) = ca.issue("a").unwrap();
        let a = Identity {
            name: "a".into(),
            ca: ca.cert.clone(),
            cert: a_cert,
            key: a_key,
        };
        let live = Live::new(&b).unwrap();
        let (listening, calling) = (
            served(&b.ca, live.clone(), None).unwrap(),
            client_config(&b.ca, Some(live.clone()), None).unwrap(),
        );
        let (sees_a, sees_b) = (
            served(&a.ca, Live::new(&a).unwrap(), None).unwrap(),
            client_config(&a.ca, Some(Live::new(&a).unwrap()), None).unwrap(),
        );
        let ends = |cert: &Option<CertificateDer<'_>>| validity(cert.as_ref().unwrap()).unwrap().1;
        // As a server, to a client that is the other node's, and as a client, to its server.
        let (_, shown) = shake(listening.clone(), sees_b.clone()).await;
        assert_eq!(ends(&shown), now + 600);
        let (took, _) = shake(sees_a.clone(), calling.clone()).await;
        assert_eq!(ends(&took.unwrap()), now + 600);

        // Made again: the very same configurations show the new one at the next handshake.
        let again = ca.renew_node("b", None, &public, now, NODE_LIFE).unwrap();
        live.swap(&again).unwrap();
        let (_, shown) = shake(listening, sees_b).await;
        assert_eq!(ends(&shown), now + NODE_LIFE.as_secs());
        let (took, _) = shake(sees_a, calling).await;
        assert_eq!(ends(&took.unwrap()), now + NODE_LIFE.as_secs());

        // Only a certificate for the key it holds is taken: not another's, nor a stranger's.
        let (other, _) = ca.issue("b").unwrap();
        assert!(live.swap(&other).is_err() && live.swap("not a certificate").is_err());
        let (mine, _) = Ca::create().unwrap().issue("b").unwrap();
        assert!(live.swap(&mine).is_err());
        assert_eq!(live.current().cert.len(), 1);
    }
}
