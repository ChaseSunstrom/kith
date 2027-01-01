//! How long a pull from a registry outside the node is waited for, and how much of what it sends
//! is read. A registry that accepts a connection and never answers, or sends a byte a second,
//! must not hold a pull for ever; one that streams gigabytes must not fill the node.

use crate::keyless;
use crate::{Context, Result, err};
use oci_client::client::{Certificate, CertificateEncoding, ClientConfig, ClientProtocol, current_platform_resolver};
use oci_client::errors::OciEnvelope;
use oci_client::manifest::{OciImageIndex, OciImageManifest, OciManifest};
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference, RegistryOperation};
use reqwest::StatusCode;
use reqwest::header::ACCEPT;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;
use tokio::io::AsyncWrite;

/// The waits on a registry outside the node: a connection, each read, and the whole of one
/// metadata fetch (a manifest, its config, the referrers of an image). Tests shorten them.
#[derive(Clone, Copy, Debug)]
pub struct Patience {
    pub connect: Duration,
    pub read: Duration,
    pub metadata: Duration,
}

impl Default for Patience {
    fn default() -> Patience {
        Patience {
            connect: Duration::from_secs(10),
            read: Duration::from_secs(30),
            metadata: Duration::from_secs(60),
        }
    }
}

/// The most a manifest, a config or a referrers index is read as: registries cap theirs at 4 MB.
const METADATA_LIMIT: usize = 4 << 20;
/// What a manifest is asked for as: an image's or an index's, in either format.
const MANIFEST_TYPES: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";
const INDEX_TYPE: &str = "application/vnd.oci.image.index.v1+json";
/// The most of an error's answer is read to be shown: its envelope is a few hundred bytes.
const ERROR_LIMIT: usize = 64 << 10;

/// The slowest a layer may arrive at, in bytes a second: its pull has the metadata wait and its size
/// at this rate. (A read timeout is idle only: a registry sending a byte every 29 s would hold a
/// pull for ever without this.)
const LAYER_FLOOR: f64 = (100 << 10) as f64;

/// The most time a layer of `size` bytes may take to arrive, `at_once` layers sharing the link:
/// `metadata` and its size at [`LAYER_FLOOR`] a share. (Its own size, not the image's: a stalled small
/// layer is not waited for as long as the biggest takes.)
pub(crate) fn layer_wait(metadata: Duration, size: i64, at_once: usize) -> Duration {
    metadata + Duration::from_secs_f64(size.max(0) as f64 * at_once.max(1) as f64 / LAYER_FLOOR)
}

/// What a registry said of a thing asked for: the thing, or that it has no such thing (or refused),
/// with what it said of it.
pub(crate) enum Lookup<T> {
    Found(T),
    Missing(String),
}

/// `fetch`, given at most `wait` (the metadata deadline). One still going then is given up on,
/// its error saying so; otherwise its error is `what: <error>`.
pub(crate) async fn within<T, E: std::fmt::Display>(
    wait: Duration,
    what: String,
    fetch: impl Future<Output = std::result::Result<T, E>>,
) -> Result<T> {
    match tokio::time::timeout(wait, fetch).await {
        Ok(fetched) => fetched.ctx(what),
        Err(_) => err(format!("{what}: no answer in {wait:?}")),
    }
}

/// Reject a known oversized body before reading it. Enforce the same limit while streaming,
/// including for chunked responses with no declared length.
pub async fn read_capped(mut reply: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let too_large = || err(format!("more than {}", human(limit)));
    if reply.content_length().is_some_and(|bytes| bytes > limit as u64) {
        return too_large();
    }
    let mut body = Vec::new();
    while let Some(chunk) = reply.chunk().await.ctx("reading the registry's answer")? {
        if chunk.len() > limit - body.len() {
            return too_large();
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// `bytes` as `4 MiB`, `64 KiB` or `100 bytes`.
fn human(bytes: usize) -> String {
    match bytes {
        b if b >= 1 << 20 && b % (1 << 20) == 0 => format!("{} MiB", b >> 20),
        b if b >= 1 << 10 && b % (1 << 10) == 0 => format!("{} KiB", b >> 10),
        b => format!("{b} bytes"),
    }
}

/// `bytes`' digest, as `sha256:HEX`.
pub(crate) fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", keyless::hex(&keyless::sha256(bytes)))
}

/// An image as [`Remote::image`] describes it: manifest, its digest, config text, the index's
/// digest (when there was one), and the manifest's text.
pub(crate) type Described = (OciImageManifest, String, String, Option<String>, String);

/// The registry an image is pulled from, asked for its metadata by kith's own reads: a manifest,
/// a config and a referrers index are read with a cap (oci-client reads each whole), within the
/// connect and read waits. Blobs stay with oci-client, which checks their digests as they stream
/// and keeps the registry's token.
pub(crate) struct Remote {
    pub(crate) oci: Client,
    http: reqwest::Client,
    plain: bool,
    auth: RegistryAuth,
}

impl Remote {
    /// `plain`: over http, not https (a registry on this machine). `certificate`: the one the
    /// node's own registry is trusted by, and no other root.
    pub(crate) fn new(
        plain: bool,
        certificate: Option<Vec<u8>>,
        auth: RegistryAuth,
        patience: Patience,
    ) -> Result<Remote> {
        let config = ClientConfig {
            protocol: match plain {
                true => ClientProtocol::Http,
                false => ClientProtocol::Https,
            },
            tls_certs_only: certificate
                .iter()
                .map(|data| Certificate {
                    encoding: CertificateEncoding::Der,
                    data: data.clone(),
                })
                .collect(),
            connect_timeout: Some(patience.connect),
            read_timeout: Some(patience.read),
            ..ClientConfig::default()
        };
        // (Not `Client::new`: it falls back to a client with every usual root when it is
        // given a certificate it cannot read.)
        let oci = Client::try_from(config).ctx("setting up the registry client")?;
        let mut http = reqwest::Client::builder()
            .connect_timeout(patience.connect)
            .read_timeout(patience.read);
        if let Some(der) = &certificate {
            let der = reqwest::Certificate::from_der(der).ctx("setting up the registry client")?;
            http = http.tls_certs_only([der]);
        }
        let http = http.build().ctx("setting up the registry client")?;
        Ok(Remote { oci, http, plain, auth })
    }

    /// `path` of `at`'s repository (`manifests/NAME`, `blobs/DIGEST`), as the registry answers it:
    /// at most `limit` bytes of it, or what it said when it has no such thing (a 404) or refused
    /// (its error envelope, when it sent one). A token is fetched as oci-client fetches one, and
    /// sent as it is asked for; a password is sent with each request.
    async fn get(
        &self,
        at: &Reference,
        path: &str,
        query: &[(&str, &str)],
        accept: &str,
        limit: usize,
    ) -> Result<Lookup<Vec<u8>>> {
        let registry = at.resolve_registry();
        let token = self
            .oci
            .auth(at, &self.auth, RegistryOperation::Pull)
            .await
            .ctx(format!("asking {registry} for a token"))?;
        let scheme = match self.plain {
            true => "http",
            false => "https",
        };
        let url = format!("{scheme}://{registry}/v2/{}/{path}", at.repository());
        let request = self.http.get(&url).query(query).header(ACCEPT, accept);
        let request = match (token, &self.auth) {
            (Some(token), _) => request.bearer_auth(token),
            (None, RegistryAuth::Basic(user, password)) => request.basic_auth(user, Some(password)),
            (None, _) => request,
        };
        let reply = request.send().await.ctx(format!("asking {url}"))?;
        let status = reply.status();
        if status.is_success() {
            return read_capped(reply, limit).await.map(Lookup::Found);
        }
        let body = read_capped(reply, ERROR_LIMIT).await.unwrap_or_default();
        let said = match serde_json::from_slice::<OciEnvelope>(&body) {
            Ok(envelope) => format!("{url}: {status}: {envelope}"),
            Err(_) => format!("{url}: {status}"),
        };
        match status {
            StatusCode::NOT_FOUND => Ok(Lookup::Missing(said)),
            _ => err(said),
        }
    }

    /// The manifest `at` names (by digest, or else by tag: `latest` when neither) and its digest.
    /// A digest that is named must be the manifest's.
    pub(crate) async fn manifest(&self, at: &Reference) -> Result<Lookup<(OciManifest, String)>> {
        Ok(match self.manifest_text(at).await? {
            Lookup::Found((manifest, digest, _)) => Lookup::Found((manifest, digest)),
            Lookup::Missing(said) => Lookup::Missing(said),
        })
    }

    /// [`manifest`](Self::manifest) with the manifest's bytes (as text), which the digest is of.
    async fn manifest_text(&self, at: &Reference) -> Result<Lookup<(OciManifest, String, String)>> {
        let name = at.digest().or(at.tag()).unwrap_or("latest");
        let body = match self
            .get(at, &format!("manifests/{name}"), &[], MANIFEST_TYPES, METADATA_LIMIT)
            .await?
        {
            Lookup::Found(body) => body,
            Lookup::Missing(said) => return Ok(Lookup::Missing(said)),
        };
        let digest = digest_of(&body);
        if name.starts_with("sha256:") && name != digest {
            return err(format!("the manifest of {at} is {digest}, not {name}"));
        }
        let manifest: OciManifest = serde_json::from_slice(&body).ctx(format!("reading the manifest of {at}"))?;
        let text = String::from_utf8(body).ctx(format!("the manifest of {at} is not UTF-8"))?;
        Ok(Lookup::Found((manifest, digest, text)))
    }

    /// What `pull_signed` needs of the image `at`: its manifest and that manifest's digest, its
    /// config (as JSON text), and, when `at` is an index, the index's digest (the manifest is
    /// the entry picked for this platform). The manifest's text, last, is what the digest is of.
    pub(crate) async fn image(&self, at: &Reference) -> Result<Described> {
        let (top, top_digest, top_text) = match self.manifest_text(at).await? {
            Lookup::Found(found) => found,
            Lookup::Missing(said) => return err(said),
        };
        let (manifest, digest, list, text) = match top {
            OciManifest::Image(manifest) => (manifest, top_digest, None, top_text),
            OciManifest::ImageIndex(index) => {
                let Some(platform) = current_platform_resolver(&index.manifests) else {
                    return err(format!("no entry of {at} is for this platform"));
                };
                match self.manifest_text(&at.clone_with_digest(platform)).await? {
                    Lookup::Found((OciManifest::Image(manifest), digest, text)) => {
                        (manifest, digest, Some(top_digest), text)
                    }
                    Lookup::Found(_) => return err(format!("the entry of {at} for this platform is not an image")),
                    Lookup::Missing(said) => return err(said),
                }
            }
        };
        let config = &manifest.config.digest;
        let body = match self
            .get(
                at,
                &format!("blobs/{config}"),
                &[],
                "application/octet-stream",
                METADATA_LIMIT,
            )
            .await?
        {
            Lookup::Found(body) => body,
            Lookup::Missing(said) => return err(said),
        };
        if digest_of(&body) != *config {
            return err(format!("the config of {at} is not {config}"));
        }
        let config = String::from_utf8(body).ctx(format!("the config of {at} is not UTF-8"))?;
        Ok((manifest, digest, config, list, text))
    }

    /// The referrers of `digest` in `at`'s repository of `artifact_type`, as the registry's index
    /// of them. A registry that has none (a 404) is `Missing`; one that cannot say is an error.
    pub(crate) async fn referrers(
        &self,
        at: &Reference,
        digest: &str,
        artifact_type: &str,
    ) -> Result<Lookup<OciImageIndex>> {
        match self
            .get(
                at,
                &format!("referrers/{digest}"),
                &[("artifactType", artifact_type)],
                INDEX_TYPE,
                METADATA_LIMIT,
            )
            .await?
        {
            Lookup::Found(body) => serde_json::from_slice::<OciImageIndex>(&body)
                .map(Lookup::Found)
                .ctx(format!("reading the referrers of {digest}")),
            Lookup::Missing(said) => Ok(Lookup::Missing(said)),
        }
    }
}

/// The most of a blob's bytes are taken as its layer's size says, and no more: one byte past that
/// is an error naming the size, and nothing past it is written. (oci-client checks a blob's
/// digest as it streams, not its size, so a registry could send on for ever.)
pub(crate) struct Capped<W> {
    inner: W,
    left: u64,
    size: u64,
    /// Where the bytes written are added up, for a pull's progress.
    seen: Arc<AtomicU64>,
}

impl<W> Capped<W> {
    pub(crate) fn new(inner: W, size: i64, seen: Arc<AtomicU64>) -> Capped<W> {
        let size = u64::try_from(size).unwrap_or(0);
        Capped {
            inner,
            left: size,
            size,
            seen,
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Capped<W> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.len() as u64 > this.left {
            let size = this.size;
            return Poll::Ready(Err(io::Error::other(format!(
                "more than the {size} bytes its descriptor gives"
            ))));
        }
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.left -= n as u64;
                this.seen.fetch_add(n as u64, Ordering::Relaxed);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod layer_wait_tests {
    use super::*;

    #[test]
    fn a_small_layer_is_not_given_the_time_of_a_big_one() {
        let metadata = Duration::from_secs(30);
        let small = layer_wait(metadata, 1 << 20, 4);
        let big = layer_wait(metadata, 500 << 20, 4);
        assert!(small < Duration::from_secs(30 + 50), "{small:?}");
        assert!(big > small * 10, "{big:?}");
        // Alone on the link, a layer has its own size's time; none or negative is the metadata wait.
        assert_eq!(layer_wait(metadata, 100 << 10, 1), metadata + Duration::from_secs(1));
        assert_eq!(layer_wait(metadata, -5, 0), metadata);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Write};

    #[tokio::test]
    async fn registry_body_limit_checks_the_length_and_the_stream() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let read = async |response: &'static str| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                for line in io::BufReader::new(&stream).lines() {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\n{response}").unwrap();
            });
            let reply = http.get(format!("http://{address}/")).send().await.unwrap();
            server.join().unwrap();
            read_capped(reply, 4).await
        };
        assert_eq!(read("Content-Length: 4\r\n\r\ndata").await.unwrap(), b"data");
        // The first reply ends at its headers. Reading even once would report a truncated body.
        for answer in [
            "Content-Length: 5\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n1\r\n!\r\n0\r\n\r\n",
        ] {
            assert_eq!(read(answer).await.unwrap_err().to_string(), "more than 4 bytes");
        }
    }
}
