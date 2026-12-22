//! A cluster's certificates and a kithd's TLS side, for the tests of `kith --server`.

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// A cluster CA, as kithd's pki.rs makes one: it signs, and nothing else.
pub struct Ca {
    common: String,
    pub cert: rcgen::Certificate,
    key: KeyPair,
}

fn ca_params(common: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, common);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
    params
}

pub fn ca(common: &str) -> Ca {
    let key = KeyPair::generate().unwrap();
    let cert = ca_params(common).self_signed(&key).unwrap();
    Ca {
        common: common.into(),
        cert,
        key,
    }
}

/// A certificate for `names` signed by `ca`, with the usages kithd gives it (pki.rs `sign`).
fn leaf(ca: &Ca, names: &[&str], usages: Vec<ExtendedKeyUsagePurpose>) -> (rcgen::Certificate, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
    let mut params = CertificateParams::new(names).unwrap();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = usages;
    params.use_authority_key_identifier_extension = true;
    let issuer = Issuer::new(ca_params(&ca.common), &ca.key);
    (params.signed_by(&key, &issuer).unwrap(), key)
}

/// A node's certificate as kithd gives it: the name it is known by, and the server name `kith` checks.
pub fn node_cert(ca: &Ca, names: &[&str]) -> (rcgen::Certificate, KeyPair) {
    leaf(
        ca,
        names,
        vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth],
    )
}

/// An identity directory as `kith identity` leaves it: the CA, then NAME.crt and its 0600 NAME.key.
pub fn identity_dir(tag: &str, cluster: &Ca) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("remote-tls-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = leaf(
        cluster,
        &["laptop.user.kith"],
        vec![ExtendedKeyUsagePurpose::ClientAuth],
    );
    std::fs::write(dir.join("ca.crt"), cluster.cert.pem()).unwrap();
    std::fs::write(dir.join("laptop.crt"), cert.pem()).unwrap();
    std::fs::write(dir.join("laptop.key"), key.serialize_pem()).unwrap();
    std::fs::set_permissions(dir.join("laptop.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
    dir
}

/// A kithd's TLS side: `node` as its certificate, and it asks clients for theirs, as kithd does
/// (`allow_unauthenticated`), and checks it against `cluster`.
pub fn server_config(cluster: &Ca, node: &(rcgen::Certificate, KeyPair)) -> Arc<ServerConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(cluster.cert.der().clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .allow_unauthenticated()
        .build()
        .unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(node.1.serialize_der()));
    Arc::new(
        ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![node.0.der().clone()], key)
            .unwrap(),
    )
}

/// The id of `cluster`: the print of its CA certificate, as kithd has it.
pub fn cluster_id(cluster: &Ca) -> String {
    let print = ring::digest::digest(&ring::digest::SHA256, cluster.cert.der());
    print.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}
