//! The way in from outside (`--ingress`, for edge nodes): HTTPS on port 443 for every
//! Service with `expose`, by the name the client asks for, passed on to the Service's
//! address on the mesh; and port 80, which answers ACME challenges and sends everything
//! else to HTTPS.
//!
//! A host's certificate and key are the Secret `tls-<host>` next to its Service
//! (`tls.crt`, `tls.key`). With `--acme`, a control node that finds none (or one that runs
//! out soon) orders one and puts it there: one that serves ingress itself, and the leader
//! while a worker does. Every node with `--ingress` answers the challenge, with the
//! thumbprint of the account (whose key is the Secret `kith-system/acme-account`, which
//! only control nodes hold); a worker reads it from the ConfigMap `kith-system/acme`, in
//! the view it is sent with the `tls-` Secrets of the exposed hosts.
//
// ponytail: TLS ends here and, for a host without `paths` or `headers`, the bytes go on
// as they are: no HTTP is read, so there is no X-Forwarded-For; a Service that asks
// (`expose.proxyProtocol`) gets the client's address in a PROXY v1 line instead. A host
// with either is read request by request with hyper (its parser, its framing, its
// limits) and each request is sent on by hyper's client, so a backend only ever sees
// requests framed by kith. Either way, to a NetworkPolicy the connection comes from this
// node, to a Service's address, as any other: the Service's proxy decides.
// A connection is cut after a time with no
// byte either way, but one that trickles a byte inside that time keeps its place in the
// room (port 80 has no limit on how slowly a request may come, only on how many). A source
// (an IPv4 address, an IPv6 /64) holds at most `PER_SOURCE` of a port's places: many
// clients behind one NAT share that.

use crate::{Shared, acme};
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, Version, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::{TokioIo, TokioTimer};
use kith_api::Resource;
use kith_api::kinds::{LAN_SUFFIX, NamespaceSpec, Protocol, SecretSpec, ServiceSpec};
use kith_api::store::{Store, now};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::{Instant, Sleep};
use tokio_rustls::TlsAcceptor;

mod link;
mod ports;
pub use ports::Ports;

pub(crate) const ACCOUNT: &str = "Secret/kith-system/acme-account";
/// The ConfigMap (namespace and name) with the account's thumbprint, which a challenge is
/// answered with: what a worker that serves ingress has of the account.
pub(crate) const THUMBPRINT: &str = "kith-system/acme";
/// Where the CA-holding node keeps the LAN root's certificate (`ca.crt`: public, for a client
/// to trust) once a Service has a LAN name.
pub(crate) const LAN_CA: &str = "ConfigMap/kith-system/mdns-ca";
/// The `keep_lan` memo key for a LAN root that cannot be read (said once, not on each pass).
const NO_LAN_CA: &str = "no LAN CA";
/// The key in `tried` of the day the LAN root's near end was last said (not a host: it has spaces).
const NEAR_END_WARNING: &str = "the LAN root ends soon";
/// A host is asked a certificate for once in this many seconds at most, so that a setup
/// that cannot work does not use up what the authority allows.
const BETWEEN_ORDERS: u64 = 3600;
/// How long one order may take (an authority that does not finish in it fails the order): so a leftover
/// `ordering` of a process that ended holds a host for no longer than this.
const ORDER_LIMIT: u64 = 600;
/// How long the leader waits on an ingress worker that does not say its view holds the account's
/// thumbprint (one that hangs, or was taken, never says it) before it orders anyway.
const WAIT_AT_MOST: u64 = 600;
/// How long a leader waits for its linearizable read before a term's first order: past it the round
/// orders nothing, and the read is tried again at the next look.
const READ_AT_MOST: Duration = Duration::from_secs(30);

/// The seconds between two orders for a host: shorter where the last was asked while a worker
/// had not said it holds the thumbprint, so that worker's 404 holds the host up less (four
/// tries an hour: an authority allows about five failed ones for a host, Let's Encrypt five).
fn between(hurried: bool) -> u64 {
    if hurried { 900 } else { BETWEEN_ORDERS }
}

/// Whether a host was asked for within `between` seconds at `now`: by this process (`tried_at`), or
/// as the store says (`store_at`, the Service's status `tls.at`, written before the ACME call, so it
/// holds across a leader change, where `tried` starts empty).
fn asked_lately(tried_at: Option<u64>, store_at: Option<u64>, now: u64, between: u64) -> bool {
    [tried_at, store_at]
        .into_iter()
        .flatten()
        .any(|at| now.saturating_sub(at) < between)
}

/// Whether orders still wait on `waits`, the ingress workers that have not said their view holds
/// the thumbprint, at `now`: up to [`WAIT_AT_MOST`] from when this wait began (`since`).
fn holds_up(since: &mut Option<u64>, waits: &[String], now: u64) -> bool {
    if waits.is_empty() {
        *since = None;
        return false;
    }
    now.saturating_sub(*since.get_or_insert(now)) < WAIT_AT_MOST
}
/// How many connections from outside at a time on each port; one over it is hung up on.
const CONNECTIONS: usize = 1024;
/// How many of them one source may hold at a time on a port (a source: an IPv4 address,
/// or the /64 of an IPv6 one).
const PER_SOURCE: usize = 64;
/// A connection on port 443 with no byte either way for this long is closed.
const IDLE: Duration = Duration::from_secs(300);
/// On port 80, where a request is small, this is all the time a connection gets,
/// bytes or no bytes: one that drips a byte now and then does not keep its place.
const IDLE_PLAIN: Duration = Duration::from_secs(30);

/// A host that is exposed: its Service, and where on the mesh that answers.
#[derive(Debug, Clone, PartialEq)]
pub struct Exposed {
    service: String,
    namespace: String,
    to: SocketAddr,
    /// Does the backend want the PROXY protocol line (`expose.proxyProtocol`)?
    proxy: bool,
    /// Requests by their path (`expose.paths`), each to a Service of `namespace`.
    routes: Vec<Route>,
    /// Set on each request (`expose.headers`).
    headers: Vec<(HeaderName, HeaderValue)>,
    /// Is its certificate the cluster CA's (`expose.issuer: cluster`), not an ACME authority's?
    cluster: bool,
    /// What opens it, and until when, if it is not open to all (`expose.link`).
    link: Option<link::Link>,
}

/// Where requests under one path go.
#[derive(Debug, Clone, PartialEq)]
struct Route {
    /// For a prefix, without its last `/` (so `/` is ``).
    path: String,
    exact: bool,
    to: SocketAddr,
}

impl Exposed {
    /// Is HTTP read on this host's connections, or are their bytes carried as they are?
    fn reads_http(&self) -> bool {
        !self.routes.is_empty() || !self.headers.is_empty() || self.link.is_some()
    }

    /// Where a request for `path` goes, if anywhere. The path is matched as the client
    /// sent it, byte for byte: nothing decoded, no `..` or `//` folded, so no way of
    /// writing one path reaches another's Service. (`/app` fits `/app` and `/app/x`, not
    /// `/application`; of those that fit the longest wins, and an exact one over a
    /// prefix as long.)
    fn route(&self, path: &str) -> Option<SocketAddr> {
        if !path.starts_with('/') {
            return None;
        }
        if self.routes.is_empty() {
            return Some(self.to);
        }
        let fits = |route: &&Route| match route.exact {
            true => path == route.path,
            false => path
                .strip_prefix(route.path.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')),
        };
        let best = self
            .routes
            .iter()
            .filter(fits)
            .max_by_key(|route| (route.path.len(), route.exact));
        best.map(|route| route.to)
    }
}

/// The exposed hosts, and the Services refused one: Service key to why. (Two Services
/// with one host: the older has it, the others are refused; one name for a host no
/// certificate authority issues for is refused too; and so is a host some Namespace
/// keeps for itself, or one a Namespace that keeps any does not name.)
//
// ponytail: two Namespaces that keep the same host both expose it (the older Service
// has it): the people who write Namespaces are the cluster's own. Refuse the second
// Namespace when it is applied if that is ever not so.
// "Older" is by when the store says a Service was first made (`Store::born`: the log's
// entry, so every node agrees and no clock says it), whatever is edited or trimmed after.
// In a store not marked yet (a member's kithd is from before), and for a Service there was
// before the mark, it is the time of the oldest revision kept, as it was: one edited more
// than `HISTORY_LIMIT` times before the mark looked as new as its oldest kept edit then.
pub fn exposed(store: &Store, prefix: Ipv6Addr) -> (BTreeMap<String, Exposed>, BTreeMap<String, String>) {
    exposed_in(store, prefix, false, now())
}

/// The LAN domains the Clusters name (`spec.lanDomains`): the lowest key's that names any, so that
/// every node takes the same; none where no Cluster does (the LAN CA's own defaults then).
pub(crate) fn lan_domains(store: &Store) -> Vec<String> {
    let said = store.list(Some("Cluster")).filter_map(|cluster| {
        let domains = kith_yaml::from_value::<Vec<String>>(&cluster.spec["lanDomains"]).ok()?;
        // (A public domain an older binary logged is not read: `kinds::lan_domains` leaves it out.)
        (!domains.is_empty()).then(|| (cluster.key(), kith_api::kinds::lan_domains(&domains)))
    });
    said.min().map(|(_, domains)| domains).unwrap_or_default()
}

/// [`exposed`] as of `at` (seconds since 1970), of a worker's view (`view`) or of the store.
fn exposed_in(
    store: &Store,
    prefix: Ipv6Addr,
    view: bool,
    at: u64,
) -> (BTreeMap<String, Exposed>, BTreeMap<String, String>) {
    let mut hosts: BTreeMap<String, Exposed> = BTreeMap::new();
    let mut refused = BTreeMap::new();
    let domains = lan_domains(store);
    let born = |service: &Resource| {
        let key = service.key();
        let oldest = || {
            let kept = store.history(&key).ok();
            (0, kept.and_then(|kept| kept.first()).map_or(u64::MAX, |first| first.at))
        };
        store.born(&key).unwrap_or_else(oldest)
    };
    let kept = store.list(Some("Namespace")).filter_map(|namespace| {
        let spec = kith_yaml::from_value::<NamespaceSpec>(&namespace.spec).ok()?;
        (!spec.hosts.is_empty()).then_some((namespace.metadata.name.as_str(), spec))
    });
    let kept = crate::resource_index(kept);
    let mut services: Vec<&Resource> = store.list(Some("Service")).collect();
    // (Stable: of the same age, by key.)
    kith_sort::by_key(&mut services, |service| born(service));
    if view {
        // A view keeps no history (a Service in it is as old as its last change), so there the
        // store's own word goes first: a Service the leader's status says was refused is last.
        let said_refused = |service: &&Resource| {
            let status = service.status.as_ref();
            status.is_some_and(|status| status["expose"]["state"] == "refused")
        };
        kith_sort::by_key(&mut services, said_refused);
        // And one it has not reported on yet (no `address`) is not served where another
        // claims its host: which came first is the leader's word, not this view's.
        let host = |service: &Resource| service.spec["expose"]["host"].as_str().map(str::to_ascii_lowercase);
        let mut claims: BTreeMap<String, usize> = BTreeMap::new();
        for claimed in services.iter().filter_map(|service| host(service)) {
            *claims.entry(claimed).or_default() += 1;
        }
        let unreported = |service: &Resource| service.status.as_ref().is_none_or(|status| status["address"].is_null());
        services.retain(|service| !unreported(service) || host(service).is_none_or(|claimed| claims[&claimed] < 2));
    }
    // (A share that has ended has its host only while no other Service wants it: to say that it ended.)
    services.sort_by_key(|service| {
        let until = service.spec["expose"]["link"]["until"].as_u64();
        until.is_some_and(|until| until <= at)
    });
    for service in services.iter().copied() {
        let Ok(spec) = kith_yaml::from_value::<ServiceSpec>(&service.spec) else {
            continue;
        };
        let port = spec.ports.iter().find(|port| port.protocol != Some(Protocol::Udp));
        let (Some(expose), Some(port)) = (spec.expose, port) else {
            continue;
        };
        let key = service.key();
        // (A headless Service has no address to send a host to: its name answers its replicas.
        // Refused at apply; one a store kept from before that check is refused here too.)
        if crate::services::headless(service) {
            refused.insert(
                key,
                "a headless Service has no address to expose: its name answers its replicas".to_string(),
            );
            continue;
        }
        let namespace = key.split('/').nth(1).unwrap_or_default();
        let address = kith_mesh::service_address(prefix, namespace, &service.metadata.name);
        let host = expose.host.to_ascii_lowercase();
        if let Some(message) = kith_api::kinds::expose_host_refused(&host) {
            refused.insert(key, message);
            continue;
        }
        // (What the LAN CA would refuse to sign for: not exposed, rather than served with no certificate.)
        let cluster = matches!(expose.issuer, Some(kith_api::kinds::ExposeIssuer::Cluster));
        if let Some(message) = cluster
            .then(|| kith_api::kinds::cluster_host_refused(&host, Some(&domains)))
            .flatten()
        {
            refused.insert(key, message);
            continue;
        }
        if let Some(message) = namespace_refusal(&kept, namespace, &host) {
            refused.insert(key, message);
            continue;
        }
        if let Some(first) = hosts.get(&host) {
            let message = format!("the host {host} is already exposed by {}", first.service);
            refused.insert(key, message);
            continue;
        }
        let to = SocketAddr::new(address.into(), port.port);
        let proxy = expose.proxy_protocol == Some(true);
        // (Only ever a Service of the exposing one's namespace: the name is all a path says.)
        let routes: Vec<Route> = expose
            .paths
            .iter()
            .map(|route| {
                let exact = route.exact == Some(true);
                Route {
                    path: kith_api::kinds::exposed_prefix(&route.path, exact).to_string(),
                    exact,
                    to: SocketAddr::new(
                        kith_mesh::service_address(prefix, namespace, &route.service).into(),
                        route.port,
                    ),
                }
            })
            .collect();
        // (Checked when applied: one that is not a header is not there.)
        let headers = expose.headers.iter().filter_map(|(name, value)| {
            Some((
                HeaderName::try_from(name.as_str()).ok()?,
                HeaderValue::try_from(value.as_str()).ok()?,
            ))
        });
        let namespace = namespace.to_string();
        hosts.insert(
            host,
            Exposed {
                namespace,
                service: key,
                to,
                proxy,
                routes,
                headers: headers.collect(),
                cluster,
                link: expose.link.as_ref().map(|link| link::Link {
                    key: link.key.clone(),
                    until: link.until,
                }),
            },
        );
    }
    lan_hosts(&services, prefix, &kept, &mut hosts, &mut refused);
    (hosts, refused)
}

/// Why `host` may not be exposed by `namespace`, for the hosts its Namespace keeps (`kept`, the
/// Namespaces with a host list): one the namespace keeps is its own; one another keeps is refused.
fn namespace_refusal(kept: &BTreeMap<&str, NamespaceSpec>, namespace: &str, host: &str) -> Option<String> {
    match kept.get(namespace) {
        Some(own) if own.keeps(host) => None,
        Some(own) => Some(format!(
            "the namespace {namespace} exposes only its Namespace's hosts ({}), and {host} is not one",
            own.hosts.join(", ").to_ascii_lowercase()
        )),
        None => kept
            .iter()
            .find(|(_, other)| other.keeps(host))
            .map(|(other, _)| format!("the host {host} is kept for the namespace {other} (its Namespace's hosts)")),
    }
}

/// The LAN names (T-1213) of the Services that opted in (`spec.lan`), added to `hosts`: each is
/// `NAME.kith.local`, to its Service's address and first TCP port, with no paths or headers. A
/// name another Service has already (`services` is in age order: the older keeps it) is refused,
/// as is a Service whose own name is no LAN name and which says none. A name under `kith.local`
/// is never an `expose.host` (refused there), so no host is both.
fn lan_hosts(
    services: &[&Resource],
    prefix: Ipv6Addr,
    kept: &BTreeMap<&str, NamespaceSpec>,
    hosts: &mut BTreeMap<String, Exposed>,
    refused: &mut BTreeMap<String, String>,
) {
    for service in services {
        let Ok(spec) = kith_yaml::from_value::<ServiceSpec>(&service.spec) else {
            continue;
        };
        let Some(name) = spec.lan_name(&service.metadata.name) else {
            continue;
        };
        let key = service.key();
        let port = spec.ports.iter().find(|port| port.protocol != Some(Protocol::Udp));
        let host = format!("{name}{LAN_SUFFIX}");
        let namespace = key.split('/').nth(1).unwrap_or_default().to_string();
        let why = if crate::services::headless(service) {
            Some("a headless Service has no address to answer on the LAN with".to_string())
        } else if port.is_none() {
            // (Refused, not skipped: the Apply took its name, so the status must say why it is not on the LAN.)
            Some("a LAN name needs a TCP port: a Service with only UDP ports has none to show".to_string())
        } else if !kith_api::kinds::lan_label(&name) {
            Some(format!("`{name}` is not a LAN name (one DNS label): give `lan.name`"))
        } else if hosts.contains_key(&host) {
            // (Not whose: a namespace learns nothing of another's by it.)
            Some(format!("the LAN name {host} is already taken"))
        } else {
            namespace_refusal(kept, &namespace, &host)
        };
        if let Some(why) = why {
            refused.entry(key).or_insert(why);
            continue;
        }
        let Some(port) = port else { continue };
        let address = kith_mesh::service_address(prefix, &namespace, &service.metadata.name);
        let exposed = Exposed {
            namespace,
            service: key,
            to: SocketAddr::new(address.into(), port.port),
            proxy: false,
            routes: Vec::new(),
            headers: Vec::new(),
            // (Its certificate is the LAN CA's, made by `keep_lan`, not the cluster's for `issuer: cluster`.)
            cluster: false,
            link: None,
        };
        hosts.insert(host, exposed);
    }
}

/// Refuse an Apply of a Service whose LAN name (`spec.lan`) another Service has, stored or in the
/// same Apply, or that is no one DNS label (the name a Service's own name gives is not checked
/// with its spec, which does not know it). (Not whose: a namespace learns nothing of another's
/// by it.)
pub fn lan_admitted(store: &Store, resources: &[Resource]) -> Result<(), String> {
    let batch: Vec<&Resource> = resources.iter().filter(|resource| resource.kind == "Service").collect();
    if batch.is_empty() {
        return Ok(());
    }
    let named = |service: &Resource| {
        let spec = kith_yaml::from_value::<ServiceSpec>(&service.spec).ok()?;
        spec.lan_name(&service.metadata.name)
    };
    let keys: std::collections::BTreeSet<String> = batch.iter().map(|service| service.key()).collect();
    let stored = store
        .list(Some("Service"))
        .filter(|service| !keys.contains(&service.key()));
    let claims: Vec<(String, String)> = stored
        .chain(batch.iter().copied())
        .filter_map(|service| Some((service.key(), named(service)?)))
        .collect();
    for service in batch {
        let key = service.key();
        // (Null is a spec left out. One that cannot be read may ask for any name.)
        if !service.spec.is_null()
            && let Err(e) = kith_yaml::from_value::<ServiceSpec>(&service.spec)
        {
            return Err(format!("Service {key}: spec: {e}"));
        }
        let Some(name) = named(service) else {
            continue;
        };
        if !kith_api::kinds::lan_label(&name) {
            return Err(format!(
                "Service {key} would be `{name}{LAN_SUFFIX}` on the LAN, and `{name}` is not one DNS label: give `lan.name`"
            ));
        }
        if claims.iter().any(|(other, theirs)| *other != key && *theirs == name) {
            return Err(format!(
                "Service {key} would be {name}{LAN_SUFFIX} on the LAN, and that name is already taken: give `lan.name` another"
            ));
        }
    }
    Ok(())
}

fn secret(store: &Store, key: &str) -> BTreeMap<String, String> {
    let spec = store.get(key).map(|secret| secret.spec.clone());
    let spec = spec.and_then(|spec| kith_yaml::from_value::<SecretSpec>(&spec).ok());
    spec.map(|spec| spec.data).unwrap_or_default()
}

pub(crate) fn tls_secret(host: &str, exposed: &Exposed) -> String {
    format!("Secret/{}/tls-{host}", exposed.namespace)
}

/// The revision kith issued. A later edit that keeps the annotations is still a
/// different revision. A missing Secret may be created with revision zero.
const ISSUED: &str = "kith.dev/tls-issued-revision";

#[derive(Clone, Copy)]
enum Renewal {
    Allowed(u64),
    Uncertain(u64),
}

fn acme_revision(store: &Store, of: &Exposed, key: &str) -> Option<u64> {
    match renewal(store, of, key)? {
        Renewal::Allowed(rev) => Some(rev),
        Renewal::Uncertain(_) => None,
    }
}

fn renewal(store: &Store, of: &Exposed, key: &str) -> Option<Renewal> {
    let Some(held) = store.get(key) else {
        return Some(Renewal::Allowed(0));
    };
    let revision = held.metadata.revision?;
    if crate::releases::owner(held).is_some() || held.metadata.annotations.contains_key(crate::kube::SENT) {
        return None;
    }
    if let Some(issued) = held.metadata.annotations.get(ISSUED) {
        return (issued.parse::<u64>().ok()? == revision).then_some(Renewal::Allowed(revision));
    }
    // Before the annotation the issuing controller recorded the source and the
    // exact Secret on the Service. A newer edit, or a different owner, takes it back.
    let tls = store.get(&of.service)?.status.as_ref()?.get("tls")?;
    let issued = matches!(tls["source"].as_str(), Some("acme" | "cluster")) && tls["secret"] == key;
    // A newly issued revision always bears the annotation. Never fall back
    // to a stale status for its replacement, even if the number was reused.
    if !issued || tls.get("revision").is_some() || !held.spec["data"]["tls.crt"].is_string() {
        return None;
    }
    let at = tls.get("issuedAt").unwrap_or(&tls["at"]).as_u64()?;
    let changed = store.history(key).ok()?.last()?.at;
    // A later revision in the same second could have come from an
    // operator. Without a revision marker, leave that decision to them.
    if changed == at && revision > 1 {
        Some(Renewal::Uncertain(revision))
    } else {
        // A recreated revision one cannot be the earlier, ambiguous
        // renewal, even when both changes have the same timestamp.
        (changed <= at && tls["state"] != "owner-unknown").then_some(Renewal::Allowed(revision))
    }
}

/// The legacy ambiguity cannot be settled by another look at the same
/// second. Keep the original issuance time, including across restarts.
/// The two events live with this revision and never grow into a history.
fn ownership_warning(service: &Resource, revision: u64, chain: &str, until: u64, at: u64) -> Option<Value> {
    let previous = service.status.as_ref()?.get("tls")?;
    let expiring = until.saturating_sub(at) < 30 * 86_400;
    let certificate = crate::os::sha256(chain.as_bytes());
    let same = previous["state"] == "owner-unknown"
        && previous["uncertainRevision"] == revision
        && previous["certificate"] == certificate;
    if same && (!expiring || previous["events"][1]["reason"] == "Expiring") {
        return None;
    }
    let first = if same {
        previous["events"][0]["at"].as_u64().unwrap_or(at)
    } else {
        at
    };
    let mut events = vec![json!({"reason":"UnknownOwner", "at":first})];
    if expiring {
        events.push(json!({"reason":"Expiring", "at":at}));
    }
    let name = &service.metadata.name;
    let namespace = service.metadata.namespace.as_deref()?;
    let renew =
        format!("kith renew-tls {name} --namespace {namespace} --revision {revision} --certificate {certificate}");
    let mut tls = json!({
        "state":"owner-unknown", "source":previous["source"], "secret":previous["secret"],
        "at":previous["at"], "uncertainRevision":revision, "expires":kith_api::store::rfc3339(until),
        "events":events, "renew":renew, "certificate":certificate
    });
    if let Some(issued) = previous.get("issuedAt") {
        tls["issuedAt"] = issued.clone();
    }
    Some(tls)
}

/// The leader checks a node's direct TLS proposal against its own copy before
/// logging it. Replicated entries keep their existing interpretation.
pub(crate) fn check_certificate_write(store: &Store, prefix: Ipv6Addr, resource: &Resource) -> Result<(), String> {
    let Some(host) = resource.metadata.name.strip_prefix("tls-") else {
        return Ok(());
    };
    if host.ends_with(LAN_SUFFIX) {
        return Ok(());
    }
    let key = resource.key();
    let (hosts, _) = exposed(store, prefix);
    let Some(of) = hosts.get(host) else {
        return Err(format!("{key}: the host is no longer exposed"));
    };
    if tls_secret(host, of) != key {
        return Err(format!("{key}: the host is now served elsewhere"));
    }
    if !of.cluster
        && store.get(&key).is_some()
        && !acme_revision(store, of, &key).is_some_and(|rev| resource.metadata.revision == Some(rev))
    {
        return Err(format!("{key}: no matching certificate revision to renew"));
    }
    Ok(())
}

/// Whether the certificate `der` was signed by the LAN CA that signs `issuer: cluster` hosts: its
/// issuer's Name is that CA's common name alone (`pki::LAN_CA_CN`).
fn lan_issued(der: &[u8]) -> bool {
    issuer_name(der).is_some_and(|issuer| issuer == common_name_der(crate::pki::LAN_CA_CN).as_slice())
}

/// Whether the certificate `chain` with `key` is one `host` keeps at `at` (see [`kept_leaf`]): parsed here
/// once. The one rule for what is wanted (`look_at`), what is asked for (`order_batch`) and what the cluster
/// makes (`issue_cluster`).
fn kept_for(chain: &str, key: &str, host: &str, cluster: bool, at: u64) -> bool {
    let Some(read) = crate::pki::certified(chain, key, host).ok() else {
        return false;
    };
    read.cert.first().is_some_and(|leaf| kept_leaf(leaf, host, cluster, at))
}

/// Whether the leaf `leaf` (DER) is one `host` keeps at `at`: not due for another, and never written over
/// while it is good unless the LAN CA's own. The rule is one-way: a LAN name and a `cluster` host are the
/// cluster's to keep as the LAN CA made them; an authority's host keeps any certificate the LAN CA did not
/// sign, so one the owner applied, or a good one from an authority, is not written over (audit). A host
/// moved from `cluster` to acme is wanted at once while its certificate is the LAN CA's (`look_at`).
fn kept_leaf(leaf: &[u8], host: &str, cluster: bool, at: u64) -> bool {
    let Some((from, until)) = validity(leaf) else {
        return false;
    };
    !due(from, until, at) && (host.ends_with(LAN_SUFFIX) || cluster || !lan_issued(leaf))
}

/// The issuer Name of the certificate `der`, as DER (its tag and contents).
pub(crate) fn issuer_name(der: &[u8]) -> Option<&[u8]> {
    let (tag, cert, _) = element(der)?;
    let (tag_tbs, tbs, _) = element(cert)?;
    if tag != 0x30 || tag_tbs != 0x30 {
        return None;
    }
    // (The version, when there is one, then the serial and the signature's algorithm, then the issuer.)
    let mut rest = tbs;
    if rest.first() == Some(&0xa0) {
        rest = element(rest)?.2;
    }
    rest = element(rest)?.2;
    rest = element(rest)?.2;
    let (tag_issuer, _, after) = element(rest)?;
    (tag_issuer == 0x30).then(|| &rest[..rest.len() - after.len()])
}

/// The DER of a Name with the one common name `cn` (a UTF8String), as an issuer's is written.
pub(crate) fn common_name_der(cn: &str) -> Vec<u8> {
    let mut value = vec![0x0c, cn.len() as u8];
    value.extend(cn.bytes());
    let mut attribute = vec![0x30, 5 + value.len() as u8, 0x06, 0x03, 0x55, 0x04, 0x03];
    attribute.extend(value);
    let mut set = vec![0x31, attribute.len() as u8];
    set.extend(attribute);
    let mut name = vec![0x30, set.len() as u8];
    name.extend(set);
    name
}

/// One DER element at the start of `der`: its tag, what is in it, and what follows it.
pub(crate) fn element(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = der.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let mut length = usize::from(first);
    if first >= 0x80 {
        let (bytes, after) = rest.split_at_checked(usize::from(first & 0x7f).min(5))?;
        length = bytes.iter().try_fold(0usize, |length, byte| {
            Some(length.checked_mul(256)? + usize::from(*byte))
        })?;
        rest = after;
    }
    let (inside, after) = rest.split_at_checked(length)?;
    Some((tag, inside, after))
}

/// A time in a certificate (`YYMMDDHHMMSSZ`, or with four digits of year) in seconds
/// since 1970.
fn time(tag: u8, text: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(text).ok()?.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 => {
            let year: u64 = text.get(..2)?.parse().ok()?;
            (year + if year < 50 { 2000 } else { 1900 }, text.get(2..)?)
        }
        0x18 => (text.get(..4)?.parse().ok()?, text.get(4..)?),
        _ => return None,
    };
    let two = |at: usize| rest.get(at..at + 2)?.parse::<u64>().ok();
    let (month, day, hour, minute, second) = (two(0)?, two(2)?, two(4)?, two(6)?, two(8)?);
    if rest.len() != 10 || !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    // (Days since 1970, with the year starting in March so the leap day comes last.)
    let year = if month <= 2 { year.checked_sub(1)? } else { year };
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = year * 365 + year / 4 - year / 100 + year / 400 + of_year;
    Some(days.checked_sub(719_468)? * 86400 + hour * 3600 + minute * 60 + second)
}

/// From when until when the certificate `der` is good.
pub(crate) fn validity(der: &[u8]) -> Option<(u64, u64)> {
    let (_, certificate, _) = element(der)?;
    let (_, mut signed, _) = element(certificate)?;
    // The version (if it says), the serial number, the algorithm, the issuer: then it.
    let (tag, _, after) = element(signed)?;
    if tag == 0xa0 {
        signed = after;
    }
    for _ in 0..3 {
        signed = element(signed)?.2;
    }
    let (_, validity, _) = element(signed)?;
    let (tag, from, rest) = element(validity)?;
    let from = time(tag, from)?;
    let (tag, until, _) = element(rest)?;
    Some((from, time(tag, until)?))
}

/// Is what an authority gave worth keeping at `at`: `host`'s, with its key, and not due
/// for another at once (one that has run out, or is not good yet, would be served instead
/// of the one held).
fn fresh(chain: &str, key: &str, host: &str, at: u64) -> bool {
    let read = crate::pki::certified(chain, key, host).ok();
    let good = read.and_then(|read| validity(read.cert.first()?));
    good.is_some_and(|(from, until)| !due(from, until, at))
}

/// Is a certificate good from `from` until `until` due for another one at `at`? Not
/// good yet, or in the last third of its time.
pub(crate) fn due(from: u64, until: u64, at: u64) -> bool {
    at < from || at >= until.saturating_sub(until.saturating_sub(from) / 3)
}

/// The certificates by host, for whoever says hello.
#[derive(Debug, Default)]
struct Certificates(Mutex<BTreeMap<String, Arc<CertifiedKey>>>);

impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name()?.to_ascii_lowercase();
        self.0.lock().ok()?.get(&host).cloned()
    }
}

#[derive(Default)]
struct Web {
    hosts: Mutex<BTreeMap<String, Exposed>>,
    /// Told when they change.
    changed: watch::Sender<()>,
    thumbprint: Mutex<Option<String>>,
    certificates: Arc<Certificates>,
}

impl Web {
    fn publish(&self, hosts: BTreeMap<String, Exposed>) {
        let mut there = self.hosts.lock().expect("nothing panics holding it");
        if *there != hosts {
            *there = hosts;
            drop(there);
            self.changed.send_replace(());
        }
    }

    /// Ends when who is let in at `host` by the link of `of` is not any more: that share is deleted, or
    /// its link is another, or `left` of its time is over. Never for a host that no link opens.
    async fn unshared(&self, host: &str, of: &Exposed, left: Duration) {
        if of.link.is_none() {
            return std::future::pending().await;
        }
        let mut changed = self.changed.subscribe();
        let same = || {
            let hosts = self.hosts.lock().expect("nothing panics holding it");
            hosts
                .get(host)
                .is_some_and(|now| now.service == of.service && now.link == of.link)
        };
        let gone = async { while same() && changed.changed().await.is_ok() {} };
        let _ = tokio::time::timeout(left, gone).await;
    }
}

/// Port 80: the answer to an ACME challenge, or the way to HTTPS for a host we have.
async fn plain(State(web): State<Arc<Web>>, headers: HeaderMap, uri: Uri) -> Response {
    if let Some(token) = uri.path().strip_prefix("/.well-known/acme-challenge/") {
        let thumbprint = web.thumbprint.lock().expect("nothing panics holding it").clone();
        return match thumbprint.filter(|_| acme::token_like(token)) {
            Some(thumbprint) => acme::answer(token, &thumbprint).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    let host = headers.get(header::HOST).and_then(|host| host.to_str().ok());
    let host = host.map(|host| host.split(':').next().unwrap_or(host).to_ascii_lowercase());
    let ours = |host: &String| web.hosts.lock().expect("nothing panics holding it").contains_key(host);
    match host.filter(ours) {
        Some(host) => {
            let path = uri.path_and_query().map_or("/", |path| path.as_str());
            let to = format!("https://{host}{path}");
            (StatusCode::PERMANENT_REDIRECT, [(header::LOCATION, to)]).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Connections that came in here and are a Service's: port 443 or 80 of a Service's own
/// address on the mesh. (Listening on a port of every address, as this does, leaves no
/// room for another listener on that port of one address.) The Service proxy takes them.
/// Unbounded, and bounded in effect: its receiver (services.rs `run`) drains at once, spawning
/// a task per connection, and serve() takes a Limits place or hangs up, so no connection
/// waits queued here longer than the accept that sent it.
pub type Strays = mpsc::UnboundedSender<TcpStream>;

/// How many connections are held at a time, in all and by each source.
#[derive(Clone)]
pub struct Limits {
    pub(crate) room: Arc<Semaphore>,
    pub(crate) sources: Arc<Mutex<BTreeMap<IpAddr, usize>>>,
    per_source: usize,
    /// How much of an IPv6 address is one source.
    bits: u32,
}

/// One connection's place under the `Limits`; given back when dropped.
pub struct Place {
    _room: OwnedSemaphorePermit,
    source: IpAddr,
    sources: Arc<Mutex<BTreeMap<IpAddr, usize>>>,
}

impl Limits {
    pub fn new(connections: usize, per_source: usize) -> Self {
        Limits {
            room: Arc::new(Semaphore::new(connections)),
            sources: Arc::default(),
            per_source,
            bits: 64,
        }
    }

    /// For callers on the mesh: a source is a node, which has a /80 of it.
    pub fn per_node(self) -> Self {
        Limits { bits: 80, ..self }
    }

    /// For the people: a source is one address, whole (a peer has an address of its own, and
    /// the peers of one /64 are not one).
    pub fn per_address(self) -> Self {
        Limits { bits: 128, ..self }
    }

    /// A place for a connection from `from`, unless it or its source has none left.
    pub fn take(&self, from: IpAddr) -> Option<Place> {
        // (A client of IPv6 has a /64 to itself: its addresses are one source. A v4
        // client of the dual-stack socket shows as a mapped address.)
        let source = match from.to_canonical() {
            IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) & (u128::MAX << (128 - self.bits)))),
            ip => ip,
        };
        let mut sources = self.sources.lock().expect("nothing panics holding the sources");
        let held = sources.entry(source).or_default();
        if *held >= self.per_source {
            return None;
        }
        // (Not until the source is known to be under its limit, nor left counted if the
        // room is full: the count only holds what is held, so the map is no bigger than
        // the room.)
        let Ok(room) = self.room.clone().try_acquire_owned() else {
            if *held == 0 {
                sources.remove(&source);
            }
            return None;
        };
        *held += 1;
        Some(Place {
            _room: room,
            source,
            sources: self.sources.clone(),
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut sources = self.sources.lock().expect("nothing panics holding the sources");
        if let Some(held) = sources.get_mut(&self.source) {
            *held -= 1;
            if *held == 0 {
                sources.remove(&self.source);
            }
        }
    }
}

/// A connection that is closed once `idle` goes by with no byte read or written, and
/// that keeps its place in the room (if it has one) while it lasts.
pub struct Idle<T> {
    inner: T,
    timer: Pin<Box<Sleep>>,
    idle: Duration,
    /// Do bytes moved start the time over?
    renews: bool,
    _room: Option<Place>,
}

impl<T> Idle<T> {
    pub fn new(inner: T, idle: Duration, room: Option<Place>) -> Self {
        let timer = Box::pin(tokio::time::sleep(idle));
        Idle {
            inner,
            timer,
            idle,
            renews: true,
            _room: room,
        }
    }

    /// The same, but `life` is all it gets, idle or not.
    fn lasting(inner: T, life: Duration, room: Option<Place>) -> Self {
        Idle {
            renews: false,
            ..Idle::new(inner, life, room)
        }
    }

    /// Starts the time over, as if a byte had moved now.
    pub fn renew(&mut self) {
        self.timer.as_mut().reset(Instant::now() + self.idle);
    }

    /// Bytes moved start the time over; a poll that has to wait asks the time.
    fn watch<R>(&mut self, cx: &mut Context<'_>, polled: Poll<std::io::Result<R>>) -> Poll<std::io::Result<R>> {
        match polled {
            Poll::Ready(_) if self.renews => self.timer.as_mut().reset(Instant::now() + self.idle),
            Poll::Ready(_) => {}
            Poll::Pending if self.timer.as_mut().poll(cx).is_ready() => {
                return Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()));
            }
            Poll::Pending => {}
        }
        polled
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Idle<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.watch(cx, polled)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Idle<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.watch(cx, polled)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_flush(cx);
        self.watch(cx, polled)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.watch(cx, polled)
    }
}

/// A port open to everyone, less what is a Service's.
struct Door {
    listener: TcpListener,
    prefix: Ipv6Addr,
    me: Ipv6Addr,
    strays: Strays,
}

impl Door {
    async fn accept(&mut self) -> (TcpStream, SocketAddr) {
        loop {
            let Ok((stream, from)) = self.listener.accept().await else {
                // (Out of file descriptors, say: not in a tight loop.)
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            match stream.local_addr() {
                Ok(SocketAddr::V6(at))
                    if for_services(at, self.prefix, self.me, crate::pods::service_range().as_ref()) =>
                {
                    let _ = self.strays.send(stream);
                }
                _ => return (stream, from),
            }
        }
    }
}

/// Whether a connection to `at` is for the Services and not for the ingress: to a mesh address
/// (not this node's own), or to an IPv4 address of the Services' range (`range`), which the
/// dual-stack listener gets as an IPv4-mapped one (T-1759).
fn for_services(
    at: std::net::SocketAddrV6,
    prefix: Ipv6Addr,
    me: Ipv6Addr,
    range: Option<&kith_mesh::pod::Range>,
) -> bool {
    match at.ip().to_ipv4_mapped() {
        Some(v4) => range.is_some_and(|range| range.contains(v4)),
        None => kith_mesh::in_mesh(prefix, *at.ip()) && *at.ip() != me,
    }
}

/// Port 80 for axum: at most `CONNECTIONS` at a time (`PER_SOURCE` from one source),
/// each cut when idle. (Past that, a client is hung up on, as on port 443.)
struct Capped(Door, Limits);

impl axum::serve::Listener for Capped {
    type Io = Idle<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Idle<TcpStream>, SocketAddr) {
        loop {
            let (stream, from) = self.0.accept().await;
            if let Some(turn) = self.1.take(from.ip()) {
                return (Idle::lasting(stream, IDLE_PLAIN, Some(turn)), from);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.listener.local_addr()
    }
}

/// The PROXY protocol v1 line for a client `from` that reached us at `to`. (A client
/// of one address family at an address of the other is `UNKNOWN`, which the protocol
/// allows: the backend then takes the connection as it is.)
fn proxy_line(from: SocketAddr, to: SocketAddr) -> String {
    match (from.ip().to_canonical(), to.ip().to_canonical()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => format!("PROXY TCP4 {src} {dst} {} {}\r\n", from.port(), to.port()),
        (IpAddr::V6(src), IpAddr::V6(dst)) => format!("PROXY TCP6 {src} {dst} {} {}\r\n", from.port(), to.port()),
        _ => "PROXY UNKNOWN\r\n".to_string(),
    }
}

/// Bytes both ways between the client and the Service; with a `line`, the Service gets
/// it first, before any byte of the client's.
async fn carry<C, S>(client: &mut C, service: &mut S, line: Option<String>)
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(line) = line
        && service.write_all(line.as_bytes()).await.is_err()
    {
        return;
    }
    let _ = tokio::io::copy_bidirectional(client, service).await;
}

/// A connection to a Service's address, cut when nothing moves on it for `IDLE`. (The
/// Service's proxy on this node takes it, and its NetworkPolicy decides, as for any other.)
async fn reach(to: SocketAddr) -> Option<Idle<TcpStream>> {
    let reached = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(to)).await;
    Some(Idle::new(reached.ok()?.ok()?, IDLE, None))
}

/// The connection on to a Service a client's connection keeps between its requests, and
/// where it goes.
type Kept = Mutex<Option<(SocketAddr, SendRequest<Body>)>>;

/// Headers that are a connection's own, not the message's: never passed on.
const HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Is `name` (lower case, as hyper has it) a header a client does not say for itself: where
/// a request is from, or what a backend may read as that? One with `_` in it too, as nginx
/// drops them: CGI, WSGI and Rack read `X_Forwarded_For` and `X-Forwarded-For` as one name.
fn forged(name: &str) -> bool {
    const FROM: [&str; 5] = [
        "forwarded",
        "x-real-ip",
        "x-client-ip",
        "x-original-url",
        "x-rewrite-url",
    ];
    name.contains('_') || name.starts_with("x-forwarded-") || FROM.contains(&name)
}

/// Takes out of `headers` what is the connection's: those always, and what `Connection`
/// names. (`Expect` too: hyper has answered it already.)
fn unhop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::try_from(name.trim()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in HOP {
        headers.remove(name);
    }
    headers.remove(header::EXPECT);
}

/// A host read as HTTP, its client's requests one by one. hyper reads them: a request it
/// cannot frame one way only (`Content-Length` twice and different, a folded or NUL
/// header, `Transfer-Encoding` that does not end in chunked) is answered 400 and goes
/// nowhere. One with both `Content-Length` and chunked is read as chunked and the
/// connection closed after it (RFC 9112 6.3): what follows it is never read as a request.
async fn serve<C>(client: C, from: SocketAddr, host: String, of: Exposed, web: Arc<Web>, turn: Place)
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // (A shared host's connection ends with its share, whatever is on its way. One that ended already
    // is still told so.)
    let left = of.link.as_ref().map_or(Duration::ZERO, |link| link.left(now()));
    let left = if left.is_zero() { IDLE } else { left };
    let of = Arc::new((of, host, Kept::default(), web, turn));
    let connection = of.clone();
    let service = hyper::service::service_fn(move |request| {
        let of = connection.clone();
        async move { Ok::<_, std::convert::Infallible>(pass(request, from, of).await) }
    });
    // ponytail: hyper's limits: 100 headers (431 past that), a request's head within about
    // 64 KiB (`max_buf_size`, looked at between reads; 431 past it) and within 30 seconds
    // of starting to read it (from the connection's start or the end of the last answer);
    // the connection's own idle time (`IDLE`, under TLS) ends one that says nothing between.
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .max_buf_size(64 * 1024);
    let served = http.serve_connection(TokioIo::new(client), service).with_upgrades();
    let (exposed, host, _, web, _) = &*of;
    tokio::select! {
        _ = served => {}
        () = web.unshared(host, exposed, left) => {}
    }
}

/// One request: to the Service its path names, as the client sent its path, with the
/// headers kith sets in place of any the client sent by those names; the answer back.
/// A body goes on as it comes, both ways; after a 101, so do the bytes. `connection`: the
/// host, where its last request went, and the client's place under the `Limits`.
async fn pass(
    mut request: Request<Incoming>,
    from: SocketAddr,
    connection: Arc<(Exposed, String, Kept, Arc<Web>, Place)>,
) -> Response {
    let (of, host, kept, ..) = &*connection;
    if let Some(link) = &of.link {
        let (method, mut uri) = (request.method().clone(), request.uri().clone());
        if let Some(answer) = link.asks(&method, &mut uri, request.headers_mut(), host, now()) {
            return answer;
        }
        *request.uri_mut() = uri;
    }
    let to = (request.method() != Method::CONNECT)
        .then(|| of.route(request.uri().path()))
        .flatten();
    let Some(to) = to else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // (A WebSocket only: any other protocol a backend switched to, h2c for one, would be
    // requests kith no longer reads, past the paths and the headers.)
    let upgrade = request.headers().get(header::UPGRADE);
    let upgrade = upgrade
        .filter(|to| to.as_bytes().eq_ignore_ascii_case(b"websocket"))
        .cloned();
    let client = upgrade.is_some().then(|| hyper::upgrade::on(&mut request));
    let (mut parts, body) = request.into_parts();
    // (Origin form, whatever the client wrote: a host in the target is not ours to follow.)
    let target = parts.uri.path_and_query().cloned();
    let Some(target) = target else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    parts.uri = Uri::from(target);
    parts.version = Version::HTTP_11;
    let headers = &mut parts.headers;
    unhop(headers);
    let theirs: Vec<HeaderName> = headers.keys().filter(|name| forged(name.as_str())).cloned().collect();
    for name in theirs {
        headers.remove(name);
    }
    let said = |text: &str| HeaderValue::try_from(text).ok();
    let ours = [
        (header::HOST, said(host)),
        (
            HeaderName::from_static("x-forwarded-for"),
            said(&from.ip().to_canonical().to_string()),
        ),
        (HeaderName::from_static("x-forwarded-proto"), said("https")),
        (HeaderName::from_static("x-forwarded-host"), said(host)),
    ];
    for (name, value) in ours {
        // (In place of what the client said: `insert`, not `append`.)
        headers.remove(&name);
        if let Some(value) = value {
            headers.insert(name, value);
        }
    }
    for (name, value) in &of.headers {
        headers.insert(name, value.clone());
    }
    if let Some(upgrade) = upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, upgrade);
    }
    let mut request = Request::from_parts(parts, Body::new(body));

    // The connection kept from the last request if it goes to the same place and is open,
    // else a new one. One kept may have been closed by the Service between: a request it
    // did not take goes once more, on a new connection.
    let reused = kept.lock().ok().and_then(|mut kept| kept.take());
    let mut sender = reused
        .filter(|(at, sender)| *at == to && !sender.is_closed())
        .map(|(_, sender)| sender);
    let (sender, mut response) = loop {
        let (fresh, mut sender) = match sender.take() {
            Some(sender) => (false, sender),
            None => match open(to).await {
                Some(sender) => (true, sender),
                None => return StatusCode::BAD_GATEWAY.into_response(),
            },
        };
        if sender.ready().await.is_err() {
            match fresh {
                true => return StatusCode::BAD_GATEWAY.into_response(),
                false => continue,
            }
        }
        match sender.try_send_request(request).await {
            Ok(response) => break (sender, response),
            Err(mut error) => match error.take_message() {
                Some(again) if !fresh => request = again,
                _ => return StatusCode::BAD_GATEWAY.into_response(),
            },
        }
    };
    let upgrade = response.headers().get(header::UPGRADE).cloned();
    unhop(response.headers_mut());
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        if let Ok(mut kept) = kept.lock() {
            *kept = Some((to, sender));
        }
        return response.map(Body::new);
    }
    // (A Service that switches when not asked to is not answering this request.)
    let (Some(client), Some(upgrade)) = (client, upgrade) else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    let service = hyper::upgrade::on(&mut response);
    // (hyper is done with the connection once it is upgraded; its place goes with the bytes.)
    let held = connection.clone();
    let left = of.link.as_ref().map_or(Duration::ZERO, |link| link.left(now()));
    tokio::spawn(async move {
        if let (Ok(client), Ok(service)) = tokio::join!(client, service) {
            let (mut client, mut service) = (TokioIo::new(client), TokioIo::new(service));
            let (of, host, _, web, _) = &*held;
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut client, &mut service) => {}
                () = web.unshared(host, of, left) => {}
            }
        }
    });
    let headers = response.headers_mut();
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, upgrade);
    response.map(Body::new)
}

/// A new connection to the Service at `to`, HTTP/1.1 on it.
async fn open(to: SocketAddr) -> Option<SendRequest<Body>> {
    let service = reach(to).await?;
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(service))
        .await
        .ok()?;
    tokio::spawn(connection.with_upgrades());
    Some(sender)
}

/// Port 443: TLS for the host asked for, then the bytes go to its Service and back.
async fn secure(mut door: Door, tls: TlsAcceptor, web: Arc<Web>, limits: Limits) {
    loop {
        // (Accepting goes on when the room is full, for what is a Service's; a client
        // there is no room for, or that holds its share already, is hung up on.)
        let (stream, from) = door.accept().await;
        let Some(turn) = limits.take(from.ip()) else {
            continue;
        };
        let (tls, web) = (tls.clone(), web.clone());
        tokio::spawn(async move {
            // (Where the client reached us: the line's destination.)
            let at = stream.local_addr();
            let stream = Idle::new(stream, IDLE, None);
            let hello = tokio::time::timeout(Duration::from_secs(10), tls.accept(stream));
            let Ok(Ok(mut client)) = hello.await else {
                return;
            };
            let Some(host) = client.get_ref().1.server_name().map(str::to_ascii_lowercase) else {
                return;
            };
            let of = web.hosts.lock().ok().and_then(|hosts| hosts.get(&host).cloned());
            let Some(of) = of else { return };
            if of.reads_http() {
                return serve(client, from, host, of, web, turn).await;
            }
            let _turn = turn;
            let line = of
                .proxy
                .then(|| at.map_or_else(|_| "PROXY UNKNOWN\r\n".into(), |at| proxy_line(from, at)));
            // (A Service that stops taking bytes does not hold the place either.)
            if let Some(mut service) = reach(of.to).await {
                carry(&mut client, &mut service, line).await;
            }
        });
    }
}

/// The thumbprint a control node wrote for workers that serve ingress (in [`THUMBPRINT`]).
fn thumbprint_of(store: &Store) -> Option<String> {
    let map = store.get(&format!("ConfigMap/{THUMBPRINT}"))?;
    map.spec["data"]["thumbprint"].as_str().map(str::to_string)
}

/// What the store (or a worker's view of it: `view`) says now: the hosts, their certificates
/// (and which are due for another), the account key if there is one, and the Services whose
/// status does not yet name the Secret of the certificate that serves them (service key and
/// what to say). Challenges are answered with the account's thumbprint, or where the account
/// key is not there (a worker's view) with the one a control node wrote down.
/// Whether a wake's `look` is used at all: by a node that serves ingress (its listeners take the
/// certificates) or by the control node that leads (it orders for the workers and keeps the
/// thumbprint written). Any other node with `--acme` would read and parse every exposed
/// host's certificate and key at each change of the store, and throw the result away.
fn looks(serves: bool, worker: bool, leading: bool) -> bool {
    serves || (!worker && leading)
}

type Looked = (Vec<(String, Exposed)>, Option<acme::Account>, Vec<(String, Value)>);

fn look(store: &Store, prefix: Ipv6Addr, web: &Web, view: bool) -> Looked {
    look_at(store, prefix, web, view, now())
}

/// [`look`] as of `at` (seconds since 1970).
fn look_at(store: &Store, prefix: Ipv6Addr, web: &Web, view: bool, at: u64) -> Looked {
    let mut hosts = exposed_in(store, prefix, view, at).0;
    // (A shared host that ended a day ago is no host any more: no certificate is asked for it either.)
    hosts.retain(|_, of| of.link.as_ref().is_none_or(|link| link.served(at)));
    let hosts = hosts;
    let mdns_root = store.get(LAN_CA).and_then(|map| map.spec["data"]["ca.crt"].as_str());
    let mut certificates = BTreeMap::new();
    let mut wanting = Vec::new();
    let mut naming = Vec::new();
    for (host, exposed) in &hosts {
        let key = tls_secret(host, exposed);
        let held = secret(store, &key);
        let read = held.get("tls.crt").zip(held.get("tls.key"));
        // A Secret in the Service's namespace may have been replaced since issuance.
        let read = read.filter(|(chain, _)| {
            !host.ends_with(LAN_SUFFIX)
                || mdns_root.is_some_and(|root| crate::pki::lan::verified_under(root, chain, host))
        });
        let read = read.and_then(|(chain, key)| crate::pki::certified(chain, key, host).ok());
        // (What is kept under the host's issuer, `kept_for`: a LAN CA's certificate is not kept for a host an
        // authority is to certify, however fresh, so the host is wanted. Its old certificate is served until
        // the order succeeds, as `certificates` below keeps it.)
        let kept = read
            .as_ref()
            .and_then(|read| read.cert.first())
            .is_some_and(|leaf| kept_leaf(leaf, host, exposed.cluster, at));
        let public = !host.ends_with(LAN_SUFFIX);
        let decision = if public && !exposed.cluster {
            renewal(store, exposed, &key)
        } else {
            None
        };
        let service = store.get(&exposed.service);
        if let Some(Renewal::Uncertain(revision)) = decision {
            if let Some(service) = service
                && let Some(chain) = held.get("tls.crt")
                && let Some((_, end)) = read.as_ref().and_then(|r| validity(r.cert.first()?)).or_else(|| {
                    // We can still read the expiry if the paired key is missing.
                    use rustls::pki_types::{CertificateDer, pem::PemObject};
                    validity(&CertificateDer::from_pem_slice(chain.as_bytes()).ok()?)
                })
                && let Some(tls) = ownership_warning(service, revision, chain, end, at)
            {
                naming.push((exposed.service.clone(), tls));
            }
        } else if public
            && service
                .and_then(|s| s.status.as_ref())
                .is_some_and(|s| s["tls"]["state"] == "owner-unknown")
        {
            // Retire a warning even if there is no issuer running yet.
            let tls = match decision {
                Some(Renewal::Allowed(rev)) if rev != 0 => {
                    json!({"state":"ready", "secret":key, "source":"acme", "revision":rev})
                }
                _ if read.is_some() => json!({"state":"ready", "secret":key, "source":"applied"}),
                _ => json!({"state":"pending", "secret":key}),
            };
            naming.push((exposed.service.clone(), tls));
        } else if kept {
            // One that is good was applied by hand or ordered earlier: either way the
            // status says which Secret it is, once.
            let status = service.and_then(|service| service.status.as_ref());
            // (Not while a node's order is under way: that node says so itself, as `acme`,
            // and two answers would race.)
            let ordering = status.is_some_and(|status| {
                let asked = status["tls"]["at"].as_u64();
                status["tls"]["state"] == "ordering"
                    && asked.is_some_and(|asked| at.saturating_sub(asked) < BETWEEN_ORDERS)
            });
            // (A LAN name of a Service that has a public host shares its one `status.tls`: the public
            // host says which Secret that is, and the LAN one would only flip it, for ever, or hide an error.)
            let shares = host.ends_with(LAN_SUFFIX)
                && hosts
                    .iter()
                    .any(|(other, of)| of.service == exposed.service && !other.ends_with(LAN_SUFFIX));
            if !ordering && !shares && status.is_none_or(|status| status["tls"]["secret"] != key.as_str()) {
                let said = json!({ "state": "ready", "secret": key, "source": "applied" });
                naming.push((exposed.service.clone(), said));
            }
        }
        if !kept && public && (exposed.cluster || matches!(decision, Some(Renewal::Allowed(_)))) {
            wanting.push((host.clone(), exposed.clone()));
        }
        // (One that has run out is still shown: the client then says what is wrong.)
        if let Some(read) = read {
            certificates.insert(host.clone(), Arc::new(read));
        }
    }
    let key = secret(store, ACCOUNT).remove("key");
    let key = key.and_then(|key| BASE64.decode(key).ok());
    let account = key.and_then(|key| acme::Account::from_pkcs8(&key).ok());
    web.publish(hosts);
    *web.certificates.0.lock().expect("nothing panics holding it") = certificates;
    let thumbprint = account.as_ref().map(acme::Account::thumbprint);
    *web.thumbprint.lock().expect("nothing panics holding it") = thumbprint.or_else(|| thumbprint_of(store));
    (wanting, account, naming)
}

fn tls_resource(key: &str, data: Value) -> Result<Resource, String> {
    let mut parts = key.split('/').skip(1);
    let (namespace, name) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    // The public mDNS root is a ConfigMap. Only the leaf Secrets contain a key.
    let kind = if key == LAN_CA { "ConfigMap" } else { "Secret" };
    let secret = json!({
        "apiVersion": "kith.dev/v1", "kind": kind,
        "metadata": { "name": name, "namespace": namespace }, "spec": { "data": data },
    });
    let secret: Resource = kith_yaml::from_value(&secret).map_err(|e| e.to_string())?;
    secret.validated()
}

async fn put(shared: &Shared, key: &str, data: Value) -> Result<(), String> {
    let mut resource = tls_resource(key, data)?;
    if key == ACCOUNT {
        resource.metadata.revision = Some(0);
    }
    put_resource(shared, resource).await
}

fn issued(key: &str, data: Value, based_on: u64) -> Result<Resource, String> {
    let mut resource = tls_resource(key, data)?;
    resource.metadata.revision = Some(based_on);
    let revision = based_on.checked_add(1).ok_or("certificate revision exhausted")?;
    resource
        .metadata
        .annotations
        .insert(ISSUED.into(), revision.to_string());
    Ok(resource)
}

async fn put_resource(shared: &Shared, resource: Resource) -> Result<(), String> {
    let command = kith_store::Command::Apply {
        resources: vec![resource],
        at: now(),
    };
    // (The ACME account's and the certificates' Secrets: this node's own writes, signed by its key.)
    shared.submit_node(command).await.map(drop).map_err(|e| e.to_string())
}

/// On the node that holds the CA (`ca`): the LAN root's certificate kept in [`LAN_CA`] while any
/// Service has a LAN name, and a certificate made for each LAN host that has none good (the
/// ingress nodes serve it from its Secret as any other: `look`). A host is tried once in half a
/// minute (`tried`): one the store refuses is not made again at every change of it.
async fn keep_lan(shared: &Shared, ca: &crate::pki::Ca, prefix: Ipv6Addr, tried: &mut BTreeMap<String, u64>) {
    let (named, kept, held, released) = {
        let state = shared.store.lock().expect("nothing panics holding the store");
        let hosts = exposed(&state.store, prefix).0;
        // The Secrets under a LAN name that no exposed host has (`released`, with their chain): the
        // leaf of a name a Service no longer names is taken away (T-1706), once the root vouches for it.
        let named_secrets: std::collections::BTreeSet<String> =
            hosts.iter().map(|(host, of)| tls_secret(host, of)).collect();
        let released: Vec<(String, String, String)> = state
            .store
            .list(Some("Secret"))
            .filter_map(|secret| {
                let key = secret.key();
                let host = secret.metadata.name.strip_prefix("tls-")?.to_string();
                let chain = secret.spec["data"]["tls.crt"].as_str()?.to_string();
                (host.ends_with(LAN_SUFFIX) && !named_secrets.contains(&key)).then_some((key, host, chain))
            })
            .collect();
        let hosts: Vec<(&String, &Exposed)> = hosts.iter().filter(|(host, _)| host.ends_with(LAN_SUFFIX)).collect();
        let at = now();
        // (Each with its held chain when it is fresh by its time: the root below checks it is still
        // under the root held now, and makes it again when not.)
        let held: Vec<(String, String, Option<String>)> = hosts
            .iter()
            .map(|(host, of)| {
                let key = tls_secret(host, of);
                let held = secret(&state.store, &key);
                let chain = held
                    .get("tls.crt")
                    .zip(held.get("tls.key"))
                    .filter(|(chain, key)| fresh(chain, key, host, at))
                    .map(|(chain, _)| chain.clone());
                (host.to_string(), key, chain)
            })
            .collect();
        let kept = state
            .store
            .get(LAN_CA)
            .and_then(|map| map.spec["data"]["ca.crt"].as_str())
            .map(str::to_owned);
        (!hosts.is_empty(), kept, held, released)
    };
    // (The root is made only once a Service has a LAN name, or a leaf is to be taken away: a CA node
    // with neither makes no key.)
    if !named && released.is_empty() {
        return;
    }
    // (Said once, the first time: each pass asks for the root again, and a failure would be said on each.)
    let lan = match ca.lan_root() {
        Ok(lan) => {
            tried.remove(NO_LAN_CA);
            lan
        }
        Err(e) => {
            tried.entry(NO_LAN_CA.to_string()).or_insert_with(|| {
                eprintln!("kithd: ingress: no LAN CA: {e}");
                now()
            });
            return;
        }
    };
    // (Said at each start, and once a day after: a root that ends soon is said again, not only once.)
    if lan.near_end() && warn_due(tried, NEAR_END_WARNING, now()) {
        eprintln!(
            "kithd: ingress: the LAN root's certificate ends within 180 days: a new root is made when it cannot cover a leaf and this node's clock is confirmed (where kithd keeps the clock, name a time server: kith.ntp or spec.ntp; otherwise move lan.key and lan.crt away by hand), and every client that trusts it must be given the new one"
        );
    }
    let lately =
        |tried: &BTreeMap<String, u64>, what: &str| tried.get(what).is_some_and(|at| now().saturating_sub(*at) < 30);
    // (Only a leaf the held root signed is taken away: a Secret under a LAN name that the owner applied
    // itself is not, and is kept. The CA holder's own write, which `own_writes` admits while no exposed
    // Service names the name.)
    // (A leaf is this node's if a root it held signed it: by signature alone, not by dates, so a leaf
    // that outlived its root's period, or a root replaced since, is still taken away.)
    let roots = ca.held_roots();
    for (key, host, chain) in &released {
        if lately(tried, key) || !roots.iter().any(|root| crate::pki::lan::signed_by(chain, root)) {
            continue;
        }
        tried.insert(key.clone(), now());
        match shared
            .submit_node(kith_store::Command::Delete { key: key.clone() })
            .await
        {
            Ok(_) => eprintln!("kithd: ingress: took away the LAN certificate of {host}: no Service names it"),
            Err(e) => eprintln!("kithd: ingress: no LAN certificate of {host} taken away: {e}"),
        }
    }
    if !named {
        return;
    }
    // A root made again (its `lan.key` and `lan.crt` removed, T-1213) signs none of the leaves
    // held: each is made again under it, fresh or not, or a client that trusts the new root would
    // be told a certificate it does not verify under.
    let rotated = kept.as_deref() != Some(lan.cert.as_str());
    if rotated && !lately(tried, LAN_CA) {
        tried.insert(LAN_CA.to_string(), now());
        if let Err(e) = put(shared, LAN_CA, json!({ "ca.crt": lan.cert })).await {
            eprintln!("kithd: ingress: keeping the LAN CA's certificate: {e}");
        }
    }
    let due: Vec<(String, String)> = held
        .into_iter()
        .filter(|(host, _, chain)| {
            let under = chain
                .as_deref()
                .is_some_and(|chain| crate::pki::lan::verified_under(&lan.cert, chain, host));
            rotated || !under
        })
        .map(|(host, key, _)| (host, key))
        .collect();
    for (host, key) in due {
        if lately(tried, &host) {
            continue;
        }
        tried.insert(host.clone(), now());
        let label = host.strip_suffix(LAN_SUFFIX).unwrap_or(&host);
        let made = lan.issue(label).map_err(|e| e.to_string());
        let kept = match made {
            Ok((chain, key_pem)) => put(shared, &key, json!({ "tls.crt": chain, "tls.key": key_pem })).await,
            Err(e) => Err(e),
        };
        match kept {
            Ok(()) => eprintln!("kithd: ingress: made a LAN certificate for {host}"),
            Err(e) => eprintln!("kithd: ingress: no LAN certificate for {host}: {e}"),
        }
    }
}

/// The node that holds the CA and serves no ingress keeps the LAN names' certificates with
/// `keep_lan`, at each change of the store and at least once a minute (T-1213).
pub async fn keep_lan_only(shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    let Some(cluster) = &shared.cluster else { return };
    let Some(ca) = cluster.ca.as_ref() else { return };
    let prefix = crate::mesh::prefix(&cluster.me.ca);
    let mut generation = shared.generation.subscribe();
    let mut lan_tried: BTreeMap<String, u64> = BTreeMap::new();
    loop {
        keep_lan(&shared, ca, prefix, &mut lan_tried).await;
        tokio::select! {
            _ = generation.changed() => {}
            () = tokio::time::sleep(Duration::from_secs(60)) => {}
            _ = stopping.changed() => break,
        }
    }
}

/// Only the start of an order takes a write turn, not progress or other status patches.
pub(crate) fn starting_order(command: &kith_store::Command) -> Option<&str> {
    let kith_store::Command::Patch { statuses } = command else {
        return None;
    };
    let [(key, fields)] = statuses.as_slice() else {
        return None;
    };
    (key.starts_with("Service/") && fields.get("tls")?["state"] == "ordering").then_some(key)
}

/// The local issuer and the leader use the same last order. A cluster certificate
/// cost no external order. An issuer that left cannot finish its outstanding order.
fn last_order(store: &Store, tls: &Value, leader: Option<kith_store::NodeId>) -> Option<u64> {
    if tls["state"] == "owner-unknown" || (tls["source"] == "cluster" && tls["state"] == "ready") {
        return None;
    }
    if tls["state"] == "ordering" {
        let by = tls["by"].as_str()?;
        if leader != Some(kith_store::node_id(by)) {
            let status = store.get(&format!("Node/{by}"))?.status.as_ref()?;
            if status["serves"]["ingress"] != true || status["state"] == "unreachable" {
                return None;
            }
        }
    }
    tls["at"].as_u64()
}

/// Check again after the previous start has reached the store. The turn ends
/// before contacting the authority. A lost issuer can hold no lock on the node.
pub(crate) fn order_busy(store: &Store, service: &str, leader: kith_store::NodeId, at: u64) -> bool {
    let asked = store
        .get(service)
        .and_then(|service| service.status.as_ref())
        .and_then(|s| last_order(store, &s["tls"], Some(leader)));
    asked_lately(None, asked, at, ORDER_LIMIT)
}

/// Say in the Service's status how its certificate is coming along.
async fn say(shared: &Shared, service: &str, tls: Value) -> bool {
    let mut fields = serde_json::Map::new();
    fields.insert("tls".into(), tls);
    let statuses = vec![(service.to_string(), fields)];
    let said = shared.submit(kith_store::Command::Patch { statuses }).await;
    if let Err(e) = &said {
        eprintln!("kithd: ingress: writing the status of {service}: {e}");
    }
    said.is_ok()
}

/// Order a certificate for `host`, unless one was asked for within `between` seconds. Whether an
/// order was made (the authority was asked) is what it returns: a host held off orders nothing.
async fn order(
    shared: &Shared,
    directory: &str,
    account: &acme::Account,
    host: &str,
    of: &Exposed,
    tried: &mut BTreeMap<String, u64>,
    between: u64,
) -> bool {
    let me = shared.members.me();
    let leader = shared.raft.metrics().borrow().current_leader;
    let key_of = tls_secret(host, of);
    let (revision, issued_at, asked, between) = {
        let state = shared.store.lock().expect("nothing panics holding the store");
        let Some(revision) = acme_revision(&state.store, of, &key_of) else {
            return false;
        };
        let tls = state
            .store
            .get(&of.service)
            .and_then(|service| service.status.clone())
            .map(|status| status["tls"].clone())
            .unwrap_or_default();
        let asked = last_order(&state.store, &tls, leader);
        // This process has no order in flight after a restart.
        let left_by_us = tls["state"] == "ordering" && tls["by"] == me && !tried.contains_key(host);
        let issued_at = state
            .store
            .get(&key_of)
            .filter(|old| !old.metadata.annotations.contains_key(ISSUED))
            .and_then(|_| tls.get("issuedAt").unwrap_or(&tls["at"]).as_u64());
        let pause = if left_by_us { between.min(ORDER_LIMIT) } else { between };
        (revision, issued_at, asked, pause)
    };
    // (Whatever the store says or cannot be told: this node asks once in that time at most.)
    if asked_lately(tried.get(host).copied(), asked, now(), between) {
        return false;
    }
    tried.insert(host.to_string(), now());
    // A certificate there would be nowhere to keep is not asked for.
    if let Err(e) = tls_resource(&key_of, json!({})) {
        let message = format!("the host's Secret cannot be named: {e}");
        say(
            shared,
            &of.service,
            json!({ "state": "error", "message": message, "by": me, "at": now() }),
        )
        .await;
        return false;
    }
    // Keep the previous issuance across retries, including the first renewal of an older Secret.
    let renewing = |mut tls: Value| {
        if revision != 0 {
            tls["secret"] = json!(&key_of);
            tls["source"] = json!("acme");
            match issued_at {
                Some(at) => tls["issuedAt"] = json!(at),
                None => tls["revision"] = json!(revision),
            }
        }
        tls
    };
    // Nor one that the store cannot be told was asked for: the next try would not know.
    if !say(
        shared,
        &of.service,
        renewing(json!({ "state": "ordering", "by": me, "at": now() })),
    )
    .await
    {
        return false;
    }
    eprintln!("kithd: ingress: asking {directory} for a certificate for {host}");
    // (An order has ten minutes: an authority that never finishes holds up no other host's.)
    let whole = tokio::time::timeout(Duration::from_secs(ORDER_LIMIT), acme::order(directory, account, host)).await;
    let ordered = match whole.unwrap_or(Err("the authority did not finish in ten minutes".into())) {
        Ok((chain, key)) if fresh(&chain, &key, host, now()) => {
            match issued(&key_of, json!({ "tls.crt": chain, "tls.key": key }), revision) {
                Ok(resource) => put_resource(shared, resource).await,
                Err(why) => Err(why),
            }
        }
        Ok(_) => Err("the authority's certificate is not good now".into()),
        Err(e) => Err(e),
    };
    let tls = match ordered {
        Ok(()) => {
            json!({ "state": "ready", "secret": &key_of, "source": "acme", "revision": revision + 1, "by": me, "at": now() })
        }
        Err(e) => {
            // (What the authority said is in it: the status keeps a few lines of it, no more.)
            let e: String = e.chars().take(500).collect();
            eprintln!("kithd: ingress: no certificate for {host}: {e}");
            renewing(json!({ "state": "error", "message": e, "by": me, "at": now() }))
        }
    };
    say(shared, &of.service, tls).await;
    true
}

/// How long a certificate the LAN CA signs for a host lasts: short, because there is no
/// revocation (one is made again in its last third, ten days before it ends).
const CLUSTER_LIFE: Duration = Duration::from_secs(30 * 86_400);

/// Sign a certificate for `host` (`expose.issuer: cluster`) with the LAN CA of the cluster CA this
/// node holds, good for `life` from `at`, keep it in the host's Secret and say so in the Service's
/// status. A host tried within [`BETWEEN_ORDERS`] seconds (by this process: `retry`) is left alone,
/// as is one whose status says an error that long ago or less (across a restart or a new leader),
/// as ACME's are; and an error the status already says is not written again.
async fn issue_cluster(
    shared: &Shared,
    ca: &crate::pki::Ca,
    host: &str,
    of: &Exposed,
    life: Duration,
    at: u64,
    retry: &mut BTreeMap<String, u64>,
) {
    let key_of = tls_secret(host, of);
    let (domains, failed, held_fresh) = {
        let state = shared.store.lock().expect("nothing panics holding the store");
        let status = state.store.get(&of.service).and_then(|service| service.status.clone());
        let tls = status.map(|status| status["tls"].clone()).unwrap_or_default();
        let failed = (tls["state"] == "error").then(|| (tls["at"].as_u64(), tls["message"].as_str().map(String::from)));
        // (A certificate that is good and not yet due is held: one made a minute ago is not made again.)
        let held = secret(&state.store, &key_of);
        let held_fresh = held
            .get("tls.crt")
            .zip(held.get("tls.key"))
            .is_some_and(|(chain, key)| kept_for(chain, key, host, true, at));
        (lan_domains(&state.store), failed, held_fresh)
    };
    if held_fresh {
        return;
    }
    let (failed_at, failed_with) = failed.unwrap_or_default();
    if asked_lately(retry.get(host).copied(), failed_at, at, BETWEEN_ORDERS) {
        return;
    }
    retry.insert(host.to_string(), at);
    let me = shared.members.me();
    let made = tls_resource(&key_of, json!({}))
        .map_err(|e| format!("the host's Secret cannot be named: {e}"))
        .and_then(|_| ca.lan(&domains))
        .and_then(|lan| lan.issue_host(host, at, life))
        .and_then(|(chain, key)| match fresh(&chain, &key, host, at) {
            true => Ok((chain, key)),
            false => Err("the LAN CA's certificate is not good now".into()),
        });
    let kept = match made {
        Ok((chain, key)) => put(shared, &key_of, json!({ "tls.crt": chain, "tls.key": key })).await,
        Err(e) => Err(e),
    };
    let tls = match kept {
        Ok(()) => {
            // (The pause is for failures: a certificate made is not held back by it, whatever comes next.)
            retry.remove(host);
            json!({ "state": "ready", "secret": key_of, "source": "cluster", "by": me, "at": at })
        }
        Err(e) => {
            let e: String = e.chars().take(500).collect();
            eprintln!("kithd: ingress: no certificate from the LAN CA for {host}: {e}");
            // (The same error again is no news: the status keeps the first one's time, and the
            // store is not written once an hour for it.)
            if failed_with.as_deref() == Some(e.as_str()) {
                return;
            }
            json!({ "state": "error", "message": e, "by": me, "at": at })
        }
    };
    say(shared, &of.service, tls).await;
}

/// The ConfigMap of [`THUMBPRINT`] that holds the ACME account's thumbprint, as a control node writes it.
pub(crate) fn thumbprint_map(thumbprint: &str) -> Result<Resource, String> {
    let (namespace, name) = THUMBPRINT.split_once('/').expect("namespace/name");
    let map = json!({
        "apiVersion": "kith.dev/v1", "kind": "ConfigMap",
        "metadata": { "name": name, "namespace": namespace }, "spec": { "data": { "thumbprint": thumbprint } },
    });
    kith_yaml::from_value::<Resource>(&map)
        .map_err(|e| e.to_string())
        .and_then(|map| map.validated())
}

/// Whether a warning kept under `what` in `tried` is said at `at`: once a day, and not again within it.
fn warn_due(tried: &mut BTreeMap<String, u64>, what: &str, at: u64) -> bool {
    let due = tried.get(what).is_none_or(|said| at.saturating_sub(*said) >= 86_400);
    if due {
        tried.insert(what.to_string(), at);
    }
    due
}

/// Write down the account's thumbprint for the workers that serve ingress (they answer the
/// authority's challenges with it, and have nothing else of the account), unless the store
/// has it already.
async fn tell_thumbprint(shared: &Shared, account: &acme::Account) {
    let thumbprint = account.thumbprint();
    let kept = thumbprint_of(&shared.store.lock().expect("nothing panics holding the store").store);
    if kept.as_deref() == Some(thumbprint.as_str()) {
        return;
    }
    let command = thumbprint_map(&thumbprint).map(|map| kith_store::Command::Apply {
        resources: vec![map],
        at: now(),
    });
    // (A control node's own write: signed by its key where the cluster requires signing, as its
    // Node's word and not a caller's, `own_writes`.)
    let told = match command {
        Ok(command) => shared.submit_node(command).await.map(drop).map_err(|e| e.to_string()),
        Err(e) => Err(e),
    };
    if let Err(e) = told {
        eprintln!("kithd: ingress: writing down the ACME account's thumbprint: {e}");
    }
}

/// The reachable workers that serve ingress from a view whose Node does not say their view holds
/// `thumbprint` (`status.thumbprint`). The authority asks any node that serves ingress, so an
/// order waits on these: asked first, one would answer the challenge 404 and the order fail.
fn unanswered(store: &Store, thumbprint: &str) -> Vec<String> {
    let waits = |status: &Value| {
        status["view"] == true
            && status["serves"]["ingress"] == true
            && status["state"] != "unreachable"
            && status["thumbprint"] != thumbprint
    };
    store
        .list(Some("Node"))
        .filter(|node| node.status.as_ref().is_some_and(waits))
        .map(|node| node.metadata.name.clone())
        .collect()
}

/// What this worker (`me`) is to say its view holds, the thumbprint it answers challenges with
/// (`holds`), where its own Node does not say it yet.
fn to_say(store: &Store, me: &str, holds: Option<&str>) -> Option<String> {
    let own = store.get(&format!("Node/{me}"))?;
    let says = own.status.as_ref().and_then(|status| status["thumbprint"].as_str());
    holds.filter(|holds| says != Some(*holds)).map(str::to_string)
}

// The batches a thread started (a test's count: the loop runs on the test's own thread).
#[cfg(test)]
thread_local! {
    static BATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    // Whether a test's batches find the account write refused (no store refuses it today).
    static REFUSE_ACCOUNT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether the account write of a batch is refused (a test's, `REFUSE_ACCOUNT`).
#[cfg(test)]
fn refusing_account() -> bool {
    REFUSE_ACCOUNT.with(|refuse| refuse.get())
}

/// Whether the account write of a batch is refused: never, outside a test.
#[cfg(not(test))]
fn refusing_account() -> bool {
    false
}

/// What the order batches of `run` keep between them: the hosts asked and when, the waits on workers,
/// and the term whose first order read the store (`ensure_linearizable`).
#[derive(Default)]
struct Batch {
    tried: BTreeMap<String, u64>,
    since: Option<u64>,
    hurried: std::collections::BTreeSet<String>,
    waited: Vec<String>,
    read_term: Option<u64>,
}

/// One batch of orders: the account made first where there is none, else the certificates `wanting`
/// asks for, one after another, from the authority at `directory`. It runs off the loop (`run`), so the
/// loop keeps looking at the store while an authority takes its time (ten minutes a host at most).
/// It returns `batch` as it stands when it ends, and whether it made progress: the account was made, or
/// an order was made. A batch that ended early (a wait, a failed read, a failed account write) or that
/// asked for nothing has not, and the loop waits a minute before the next one.
#[allow(clippy::too_many_arguments)]
async fn order_batch(
    shared: Arc<Shared>,
    prefix: Ipv6Addr,
    halt: Arc<AtomicBool>,
    directory: String,
    account: Option<acme::Account>,
    wanting: Vec<(String, Exposed)>,
    leading: bool,
    term: u64,
    mut batch: Batch,
) -> (Batch, Progress) {
    #[cfg(test)]
    BATCHES.with(|n| n.set(n.get() + 1));
    let shared: &Shared = &shared;
    let Some(account) = account else {
        if refusing_account() {
            return (batch, Progress::Refused);
        }
        let made = acme::Account::generate().map(|key| json!({ "key": BASE64.encode(key) }));
        let put = match made {
            Ok(data) => put(shared, ACCOUNT, data).await,
            Err(e) => Err(e),
        };
        let progress = match &put {
            Ok(()) => Progress::Made,
            Err(e) => {
                eprintln!("kithd: ingress: keeping an ACME account key: {e}");
                Progress::Refused
            }
        };
        return (batch, progress);
    };
    // A worker answers a challenge with the thumbprint its view holds: none is asked for until each that
    // serves ingress says it has it (its view may be any while behind). The store's change when one says
    // it wakes this again.
    let print = account.thumbprint();
    let waits = unanswered(
        &shared.store.lock().expect("nothing panics holding the store").store,
        &print,
    );
    if holds_up(&mut batch.since, &waits, now()) {
        if waits != batch.waited {
            eprintln!(
                "kithd: ingress: no certificate is asked for until each ingress worker's view holds the ACME account's thumbprint (ten minutes at most); waiting on: {}",
                waits.join(", ")
            );
        }
        batch.waited = waits;
        return (batch, Progress::Idle);
    }
    // Waited long enough on one that never said: asked anyway, and a host that fails so is asked again in
    // fifteen minutes, not an hour.
    let past = !waits.is_empty();
    if past && waits != batch.waited {
        eprintln!(
            "kithd: ingress: certificates are asked for without waiting longer on {}, whose view has not said it holds the ACME account's thumbprint for ten minutes (a challenge there may fail)",
            waits.join(", ")
        );
    }
    batch.waited = waits;
    // The leader's first order of a term follows a linearizable read: the store has then applied what the
    // old leader committed, its `tls.at` for each Service, which an empty `tried` cannot tell. A read that
    // fails or is late orders nothing this round.
    if leading && batch.read_term != Some(term) {
        let read = tokio::time::timeout(READ_AT_MOST, shared.raft.ensure_linearizable());
        match read.await {
            Ok(Ok(_)) => batch.read_term = Some(term),
            Ok(Err(e)) => {
                eprintln!("kithd: ingress: no certificate is asked for yet, the store is not read: {e}");
                return (batch, Progress::Idle);
            }
            Err(_) => {
                eprintln!("kithd: ingress: no certificate is asked for yet, the store is not read in time");
                return (batch, Progress::Idle);
            }
        }
    }
    let mut progress = Progress::Idle;
    for (host, of) in &wanting {
        // (Asked to halt: this node no longer orders. The batch keeps its state, `tried` included, for when it does.)
        if halt.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        // (The store is read again before each order: a host that one before it took too long for may have
        // been removed from its Service, or moved to the cluster's CA, since this batch began.)
        // (And a host whose certificate is good now, applied by hand meanwhile, is not ordered over.)
        let still = {
            let state = shared.store.lock().expect("nothing panics holding the store");
            let (hosts, _) = exposed(&state.store, prefix);
            let named = hosts
                .iter()
                .any(|(name, now_of)| name == host && now_of.service == of.service && !now_of.cluster);
            let held = secret(&state.store, &tls_secret(host, of));
            let good = held
                .get("tls.crt")
                .zip(held.get("tls.key"))
                .is_some_and(|(chain, key)| kept_for(chain, key, host, of.cluster, now()));
            named && !good
        };
        if !still {
            continue;
        }
        let before = batch.tried.get(host).copied();
        let pause = between(batch.hurried.contains(host));
        if order(shared, &directory, &account, host, of, &mut batch.tried, pause).await {
            progress = Progress::Made;
        }
        // (What the pause after an order is: set by how that order was asked.)
        if batch.tried.get(host).copied() != before {
            if past {
                batch.hurried.insert(host.clone());
            } else {
                batch.hurried.remove(host);
            }
        }
    }
    (batch, progress)
}

/// How an order batch ended: something was made (a certificate, or the account), nothing was, or the account
/// could not be written. A refused write is itself a change in the store, so it holds whatever changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Progress {
    Made,
    Idle,
    Refused,
}

/// Whether the account write was refused less than a minute ago: then no batch starts, whatever woke the loop.
fn refused_within_minute(refused_at: Option<Instant>) -> bool {
    refused_at.is_some_and(|at| at.elapsed() < Duration::from_secs(60))
}

/// Whether the next batch waits for a change in the store or a minute, after a batch that ended. Not after one
/// that made something; always after one whose account write was refused; after an idle one, not when a change
/// came during it (the change may be what it was waiting for).
fn ended_hold(progress: Progress, changed_during: bool) -> bool {
    match progress {
        Progress::Made => false,
        Progress::Refused => true,
        Progress::Idle => !changed_during,
    }
}

/// What woke `run`'s loop while it waited.
enum Woke {
    /// A change in the store.
    Changed,
    /// A minute.
    Minute,
    /// The batch in hand ended.
    Ended(Result<(Batch, Progress), tokio::task::JoinError>),
    /// The ports are had, or cannot be served.
    Served(Result<Option<Serving>, tokio::task::JoinError>),
}

/// A task in hand (the order batch, or the wait for the ports), awaited where it runs: pending while
/// there is none (`run` selects on it).
async fn finished<T>(task: &mut Option<tokio::task::JoinHandle<T>>) -> Result<T, tokio::task::JoinError> {
    match task {
        Some(task) => task.await,
        None => std::future::pending().await,
    }
}

/// Until told to stop: with `strays` (`--ingress`), serve ports 443 and 80 from what the store
/// (or this worker's view of it) holds; on a control node with `acme` (a directory URL), order
/// the certificates that are missing, where it serves ingress itself or, as the leader, while
/// any node does. A worker orders nothing: its writes would be refused, and it is never sent
/// the account key.
pub async fn run(
    shared: Arc<Shared>,
    acme: Option<String>,
    strays: Option<(Strays, Arc<Ports>)>,
    mut stopping: watch::Receiver<bool>,
) {
    let Some(cluster) = &shared.cluster else { return };
    let prefix = crate::mesh::prefix(&cluster.me.ca);
    let web = Arc::new(Web::default());
    // (Where the ports cannot be had, the loop goes on without serving: the orders, the cluster's
    // certificates and the LAN names' are still made and kept here, and the proxy takes the ports as
    // it does. They are tried for again off the loop, and this node's status says why it waits.)
    let mut served = None;
    let mut opening = None;
    if let Some((strays, ports)) = strays {
        match ports.bind().await {
            Ok(listeners) => served = serving(&shared, prefix, &web, strays, listeners),
            Err(e) => {
                ports.wait(e.to_string());
                let (shared, web) = (shared.clone(), web.clone());
                opening = Some(tokio::spawn(async move {
                    let listeners = ports.take(ports::AGAIN).await;
                    serving(&shared, prefix, &web, strays, listeners)
                }));
            }
        }
    }
    let me = shared.members.me().to_string();
    // (reqwest's TLS wants to be told once which crypto to use.)
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut generation = shared.generation.subscribe();
    let mut issued = BTreeMap::new();
    let mut lan_tried = BTreeMap::new();
    let mut said = false;
    // (What this worker last said its view holds, and when.)
    let mut saying: Option<(String, Instant)> = None;
    // (The order batch's state while none runs; while one does, it is with the task, `ordering`.)
    let mut batch = Some(Batch::default());
    let mut ordering: Option<tokio::task::JoinHandle<(Batch, Progress)>> = None;
    // (Set while the batch in hand is to stop before its next host: this node no longer orders.)
    let halt = Arc::new(AtomicBool::new(false));
    // (Set by a batch that made no order or ended early: the next one is not started at once. It waits for a
    // change in the store or a minute, as the loop did before, and is cleared by either.)
    let mut hold = false;
    // (Whether a change in the store came while the batch in hand ran.)
    let mut changed_in_batch = false;
    // (When the last account write was refused: no batch starts within a minute of it, whatever wakes the loop.)
    let mut refused_at: Option<Instant> = None;
    loop {
        let (leading, term) = {
            let metrics = shared.raft.metrics().borrow().clone();
            (metrics.current_leader == Some(metrics.id), metrics.current_term)
        };
        let (worker, wanted, (wanting, account, naming)) = {
            let state = shared.store.lock().expect("nothing panics holding the store");
            let worker = crate::access::is_worker(&state.store, &me);
            let mut nodes = state.store.list(Some("Node"));
            let wanted = nodes.any(|node| node.status.as_ref().is_some_and(|s| s["serves"]["ingress"] == true));
            // (The node that holds the CA key signs for the hosts that say `issuer: cluster`, leader or not.)
            let looked = match looks(served.is_some(), worker, leading || (!worker && cluster.ca.is_some())) {
                true => look(&state.store, prefix, &web, worker),
                false => Default::default(),
            };
            (worker, wanted, looked)
        };
        let leads = !worker && leading;
        // The hosts the cluster CA signs for are not the authority's to be asked.
        let (own, wanting): (Vec<_>, Vec<_>) = wanting.into_iter().partition(|(_, of)| of.cluster);
        if let Some(ca) = cluster.ca.as_ref().filter(|_| !worker) {
            for (host, of) in &own {
                issue_cluster(&shared, ca, host, of, CLUSTER_LIFE, now(), &mut issued).await;
            }
            keep_lan(&shared, ca, prefix, &mut lan_tried).await;
        }
        if worker && acme.is_some() && !said {
            said = true;
            eprintln!(
                "kithd: ingress: --acme does nothing on a worker: the leading control node orders its certificates \
                 (give the control nodes --acme)"
            );
        }
        // Who orders: a control node that serves ingress, and the leader for the workers that do.
        let orders = !worker && (served.is_some() || (leads && wanted));
        for (service, tls) in naming {
            // A single observer records both thresholds, even when the
            // cluster has no control node configured to place orders.
            let warning = tls["state"] == "owner-unknown"
                || shared
                    .store
                    .lock()
                    .expect("nothing panics holding the store")
                    .store
                    .get(&service)
                    .and_then(|s| s.status.as_ref())
                    .is_some_and(|s| s["tls"]["state"] == "owner-unknown");
            let report = if warning { leads } else { orders };
            if report {
                say(&shared, &service, tls).await;
            }
        }
        // The leader keeps the thumbprint written whether or not anything is ordered now, so
        // a worker has it before a renewal asks; and whoever orders writes it first.
        if let Some(account) = account.as_ref().filter(|_| acme.is_some() && (leads || orders)) {
            tell_thumbprint(&shared, account).await;
        }
        // A worker that serves ingress says when its view holds the thumbprint it answers
        // challenges with: the leader orders once each one has it. (The same word again only
        // after a while: one refused, or a view not caught up yet, is not sent at every change.)
        if worker && served.is_some() {
            let holds = web.thumbprint.lock().expect("nothing panics holding it").clone();
            let says = to_say(
                &shared.store.lock().expect("nothing panics holding the store").store,
                &me,
                holds.as_deref(),
            );
            let again =
                |(was, at): &(String, Instant)| Some(was) != says.as_ref() || at.elapsed() > Duration::from_secs(10);
            if let Some(print) = says.clone().filter(|_| saying.as_ref().is_none_or(again)) {
                saying = Some((print.clone(), Instant::now()));
                let fields = serde_json::Map::from_iter([("thumbprint".to_string(), Value::from(print))]);
                let statuses = vec![(format!("Node/{me}"), fields)];
                if let Err(e) = shared.submit(kith_store::Command::Patch { statuses }).await {
                    eprintln!("kithd: ingress: saying this node's view holds the ACME account's thumbprint: {e}");
                }
            }
        }
        // One batch runs at a time, off the loop, so the loop keeps looking at the store while an
        // authority takes its time (ten minutes a host at most). A batch that ends hands its state back
        // in the select below, the moment it ends.
        match acme.as_deref() {
            // (Not ordering any more: the batch in hand stops before its next host, and keeps its state (`tried`,
            // so a restart's or a new leader's empty one is not what a lost lead leaves). Its order in progress
            // finishes, as an order does.)
            _ if !orders => {
                if ordering.is_some() {
                    halt.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
            Some(directory) if !wanting.is_empty() && !hold && !refused_within_minute(refused_at) => {
                if let Some(state) = batch.take() {
                    halt.store(false, std::sync::atomic::Ordering::Relaxed);
                    ordering = Some(tokio::spawn(order_batch(
                        shared.clone(),
                        prefix,
                        halt.clone(),
                        directory.to_string(),
                        account,
                        wanting,
                        leading,
                        term,
                        state,
                    )));
                }
            }
            _ => {}
        }
        let woke = tokio::select! {
            _ = generation.changed() => Woke::Changed,
            () = tokio::time::sleep(Duration::from_secs(60)) => Woke::Minute,
            ended = finished(&mut ordering) => Woke::Ended(ended),
            got = finished(&mut opening) => Woke::Served(got),
            _ = stopping.changed() => break,
        };
        match woke {
            // (Looked at again at once, now for what the ingress serves.)
            Woke::Served(got) => {
                opening = None;
                served = got.unwrap_or_else(|e| {
                    eprintln!("kithd: no ingress: waiting for its ports ended: {e}");
                    None
                });
            }
            // (A change while a batch runs is noted: the batch that ends after it is not held.)
            Woke::Changed => {
                changed_in_batch = ordering.is_some();
                hold = false;
            }
            // (The minute: the next batch may start.)
            Woke::Minute => hold = false,
            // (A batch that ended: one that made no order, or ended early, is not followed at once.)
            Woke::Ended(Ok((back, progress))) => {
                ordering = None;
                batch = Some(back);
                if progress == Progress::Refused {
                    refused_at = Some(Instant::now());
                }
                hold = ended_hold(progress, changed_in_batch);
                changed_in_batch = false;
            }
            Woke::Ended(Err(e)) => {
                ordering = None;
                eprintln!("kithd: ingress: an order batch ended without its state: {e}");
                batch = Some(Batch::default());
                hold = true;
                changed_in_batch = false;
            }
        }
    }
    if let Some(task) = ordering.take() {
        task.abort();
    }
    if let Some(task) = opening.take() {
        task.abort();
    }
    if let Some((secure, plain)) = served {
        secure.abort();
        plain.abort();
    }
}

/// The two tasks that serve HTTPS and HTTP.
type Serving = (tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>);

/// Serve the listeners of ports 443 and 80 from `web`; the two tasks that do, or nothing
/// (said why) where TLS cannot be had.
fn serving(
    shared: &Shared,
    prefix: Ipv6Addr,
    web: &Arc<Web>,
    strays: Strays,
    [https, http]: [TcpListener; 2],
) -> Option<Serving> {
    let tls = match crate::pki::ingress_config(web.certificates.clone()) {
        Ok(tls) => TlsAcceptor::from(tls),
        Err(e) => {
            eprintln!("kithd: no ingress: {e}");
            return None;
        }
    };
    let me = kith_mesh::node_address(prefix, shared.members.me());
    let door = |listener| Door {
        listener,
        prefix,
        me,
        strays: strays.clone(),
    };
    let (https, http) = (door(https), door(http));
    let secure = tokio::spawn(secure(https, tls, web.clone(), Limits::new(CONNECTIONS, PER_SOURCE)));
    let router = axum::Router::new().fallback(plain).with_state(web.clone());
    let http = Capped(http, Limits::new(CONNECTIONS, PER_SOURCE));
    let plain = tokio::spawn(async move {
        let _ = axum::serve(http, router).await;
    });
    eprintln!("kithd: ingress on ports 443 and 80");
    Some((secure, plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A worker that never says its view holds the thumbprint holds orders up for
    /// [`WAIT_AT_MOST`], not for ever; one that answers ends the wait, and a new one starts
    /// its own. Ordered past such a worker, a host is asked again sooner than an hour.
    #[test]
    fn a_worker_that_never_answers_holds_orders_up_for_a_while_only() {
        let silent = vec!["edge".to_string()];
        let mut since = None;
        assert!(holds_up(&mut since, &silent, 1000));
        assert!(holds_up(&mut since, &silent, 1000 + WAIT_AT_MOST - 1));
        assert!(!holds_up(&mut since, &silent, 1000 + WAIT_AT_MOST));
        assert!(!holds_up(&mut since, &silent, 1000 + 10 * WAIT_AT_MOST));
        // It answered: nothing waits, and the next wait is counted from its own start.
        assert!(!holds_up(&mut since, &[], 5000));
        assert!(holds_up(&mut since, &silent, 6000));
        assert!(!holds_up(&mut since, &silent, 6000 + WAIT_AT_MOST));
        // (Four tries an hour: an authority allows about five failed ones for a host.)
        assert_eq!((between(true), between(false)), (900, BETWEEN_ORDERS));
    }

    /// A new leader's `tried` is empty: the store's `tls.at`, which the old leader wrote before its
    /// ACME call, is what keeps it from ordering a host the old one asked for within `between`.
    /// One asked long ago, or never, is due; this process's own ask counts the same way.
    #[test]
    fn asked_lately_a_new_leader_orders_no_host_the_old_one_asked_for() {
        let (now, between) = (1_000_000, BETWEEN_ORDERS);
        let ago = |secs: u64| now - secs;
        assert!(asked_lately(None, Some(ago(60)), now, between));
        assert!(!asked_lately(None, Some(ago(2 * between)), now, between));
        assert!(!asked_lately(None, None, now, between));
        assert!(asked_lately(Some(ago(60)), None, now, between));
        let long_ago = ago(2 * between);
        assert!(!asked_lately(Some(long_ago), Some(long_ago), now, between));
        // (Exactly `between` seconds ago is due again; one second less is not.)
        assert!(!asked_lately(None, Some(ago(between)), now, between));
        assert!(asked_lately(None, Some(ago(between - 1)), now, between));
    }

    /// A new leader's `tried` is empty: `order()` must hold a host off by its Service's `tls.at`
    /// alone, asked a minute ago by the old leader. It returns before any ACME call. The directory
    /// is a closed port on 127.0.0.1, so a call would fail and write an error into the status; the
    /// status must keep the old `tls.at`, and nothing is tried or written for the account.
    #[tokio::test]
    async fn asked_lately_order_holds_a_host_off_by_the_stores_tls_at() {
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("asked-lately-order", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        let leads = shared.raft.wait(Some(Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        let source = "\
apiVersion: kith.dev/v1
kind: Service
metadata: { name: web, namespace: shop }
spec: { selector: { app: web }, ports: [{ port: 80 }] }
";
        let resources = Resource::from_source(source).unwrap().into_iter().map(Result::unwrap);
        let apply = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(apply).await.unwrap();
        let asked = now() - 60;
        // (An error says the same ask: the store's `tls.at` holds a host off whatever the state. An `ordering`
        // this node wrote is not an ask of its own (`order`), so it is not the case tested here.)
        let fields = serde_json::Map::from_iter([(
            "tls".to_string(),
            json!({ "state": "error", "message": "asked", "by": "a", "at": asked }),
        )]);
        let patch = kith_store::Command::Patch {
            statuses: vec![("Service/shop/web".to_string(), fields)],
        };
        shared.submit(patch).await.unwrap();

        // (Port 1 is one nothing listens on and no test binds, unlike one that was let go.)
        let directory = "http://127.0.0.1:1/directory";
        let account = acme::Account::from_pkcs8(&acme::Account::generate().unwrap()).unwrap();
        let of = routed(at(9), Vec::new(), &[]);
        let mut tried = BTreeMap::new();
        order(
            &shared,
            directory,
            &account,
            "shop.example.org",
            &of,
            &mut tried,
            BETWEEN_ORDERS,
        )
        .await;

        assert!(tried.is_empty(), "a host the store says was asked lately is not tried");
        let status = shared
            .store
            .lock()
            .unwrap()
            .store
            .get("Service/shop/web")
            .unwrap()
            .status
            .clone()
            .unwrap();
        assert_eq!(
            (status["tls"]["state"].as_str(), status["tls"]["at"].as_u64()),
            (Some("error"), Some(asked))
        );
        assert!(shared.store.lock().unwrap().store.get(ACCOUNT).is_none());
    }

    #[test]
    fn hosts_and_certificate_times() {
        let mut store = Store::default();
        let source = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: web, namespace: shop }\nspec:\n  \
                      selector: { app: web }\n  ports: [{ port: 53, protocol: udp }, { port: 8080 }]\n  \
                      expose: { host: Shop.Example.org, via: edge }\n---\n\
                      apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: inner }\nspec:\n  \
                      selector: { app: inner }\n  ports: [{ port: 80 }]\n";
        for resource in Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let prefix = kith_mesh::prefix(b"ca");
        let (hosts, refused) = exposed(&store, prefix);
        assert!(refused.is_empty());
        let to = SocketAddr::new(kith_mesh::service_address(prefix, "shop", "web").into(), 8080);
        assert_eq!(hosts.len(), 1);
        let shop = &hosts["shop.example.org"];
        assert_eq!((shop.service.as_str(), shop.to), ("Service/shop/web", to));
        assert_eq!(tls_secret("shop.example.org", shop), "Secret/shop/tls-shop.example.org");
        assert!(tls_resource("Secret/shop/tls-shop.example.org", json!({ "tls.crt": "c" })).is_ok());

        // A certificate says from when until when; another is due in its last third.
        let mut params = rcgen::CertificateParams::new(vec!["shop.example.org".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 3, 1);
        params.not_after = rcgen::date_time_ymd(2026, 5, 30);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        let (from, until) = validity(certificate.der()).unwrap();
        // (1 March 2026 and 30 May 2026, 90 days on.)
        assert_eq!((from, until), (1_772_323_200, 1_772_323_200 + 90 * 86400));
        assert!(due(from, until, from - 1) && !due(from, until, from + 59 * 86400));
        assert!(due(from, until, from + 60 * 86400) && due(from, until, until + 1));
        let read = crate::pki::certified(&certificate.pem(), &key.serialize_pem(), "shop.example.org").unwrap();
        assert_eq!(validity(&read.cert[0]), Some((from, until)));
        // What an authority gives is kept while it is good, not once it has run out,
        // before it starts, or for another host.
        let fresh = |host, at| fresh(&certificate.pem(), &key.serialize_pem(), host, at);
        assert!(fresh("shop.example.org", from + 86400));
        assert!(!fresh("shop.example.org", until + 1) && !fresh("shop.example.org", from - 1));
        assert!(!fresh("other.example.org", from + 86400));
        assert!(
            crate::pki::certified(
                &certificate.pem(),
                &rcgen::KeyPair::generate().unwrap().serialize_pem(),
                "shop.example.org"
            )
            .is_err()
        );

        // Port 80: a challenge's answer once there is an account, HTTPS for a host we
        // have, nothing for anyone else.
        let web = Arc::new(Web::default());
        *web.hosts.lock().unwrap() = hosts;
        let ask = |host: &'static str, path: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, host.parse().unwrap());
            let reply = plain(State(web.clone()), headers, path.parse().unwrap());
            let reply = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(reply);
            let to = reply
                .headers()
                .get(header::LOCATION)
                .map(|to| to.to_str().unwrap().to_string());
            (reply.status().as_u16(), to)
        };
        let moved = ask("Shop.Example.org:80", "/a?b=1");
        assert_eq!(moved, (308, Some("https://shop.example.org/a?b=1".into())));
        assert_eq!(ask("evil.example", "/a"), (404, None));
        let challenge = "/.well-known/acme-challenge/tok";
        assert_eq!(ask("shop.example.org", challenge).0, 404);
        *web.thumbprint.lock().unwrap() = Some("print".into());
        assert_eq!(ask("anything", challenge).0, 200);
        assert_eq!(ask("anything", "/.well-known/acme-challenge/a%3Cb").0, 404);

        assert_eq!(time(0x17, b"700101000001Z"), Some(1));
        assert_eq!(time(0x18, b"20000229120000Z"), Some(951_825_600));
        assert_eq!(time(0x17, b"491231235959Z"), Some(2_524_607_999));
        assert_eq!(time(0x17, b"7001010000Z"), None);
        assert_eq!(validity(b"\x30\x03\x30\x01"), None);
        assert_eq!(validity(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]), None);
    }

    #[test]
    fn a_second_service_on_one_host_is_refused() {
        let mut store = Store::default();
        let service = |name: &str, host: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name} }}\nspec:\n  \
                 selector: {{ app: {name} }}\n  ports: [{{ port: 80 }}]\n  expose: {{ host: {host}, via: edge }}\n---\n"
            )
        };
        // (Applied last to first: the key decides, not the order.)
        let source = [
            service("b", "Shop.example.org"),
            service("c", "other.example.org"),
            service("a", "shop.example.org"),
        ];
        for resource in Resource::from_source(&source.concat()).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let (hosts, refused) = exposed(&store, kith_mesh::prefix(b"ca"));
        assert_eq!(hosts["shop.example.org"].service, "Service/default/a");
        assert_eq!(hosts["other.example.org"].service, "Service/default/c");
        let said = "the host shop.example.org is already exposed by Service/default/a";
        assert_eq!(
            refused,
            BTreeMap::from([("Service/default/b".to_string(), said.to_string())])
        );
    }

    /// Services from `name: spec-lines` pairs, in the namespace `default`.
    fn lan_services(store: &mut Store, services: &[(&str, &str)]) {
        for (name, spec) in services {
            let source = format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name} }}\nspec:\n  \
                 selector: {{ app: {name} }}\n  ports: [{{ port: 8080 }}]\n{spec}\n"
            );
            for resource in Resource::from_source(&source).unwrap() {
                store.apply(resource.unwrap()).unwrap();
            }
        }
    }

    /// A Service that opts in (`lan`) is a host `NAME.kith.local` to its first TCP port; one that
    /// does not is not; and a name two want goes to the older, the other being refused.
    #[test]
    fn a_service_that_opts_in_is_a_host_under_kith_local() {
        let mut store = Store::default();
        let prefix = kith_mesh::prefix(b"ca");
        lan_services(
            &mut store,
            &[
                ("web", "  lan: {}"),
                ("shop", "  lan: { name: store }"),
                ("quiet", "  expose: { host: quiet.example.org, via: edge }"),
                ("dotted.name", "  lan: {}"),
                ("store", "  lan: {}"),
            ],
        );
        let (hosts, refused) = exposed(&store, prefix);
        let to = |name: &str| SocketAddr::new(kith_mesh::service_address(prefix, "default", name).into(), 8080);
        assert_eq!(hosts["web.kith.local"].to, to("web"));
        assert_eq!(hosts["web.kith.local"].service, "Service/default/web");
        assert!(hosts["web.kith.local"].routes.is_empty() && !hosts["web.kith.local"].proxy);
        assert_eq!(hosts["store.kith.local"].service, "Service/default/shop");
        assert_eq!(hosts["dotted-name.kith.local"].to, to("dotted.name"));
        assert!(hosts.contains_key("quiet.example.org") && !hosts.contains_key("quiet.kith.local"));
        assert_eq!(hosts.len(), 4);
        let said = "the LAN name store.kith.local is already taken";
        assert_eq!(
            refused,
            BTreeMap::from([("Service/default/store".to_string(), said.to_string())])
        );
    }

    /// An Apply whose Service would have a LAN name another has, stored or alongside, is refused,
    /// its own again is not.
    #[test]
    fn a_lan_name_another_service_has_is_refused_when_applied() {
        let mut store = Store::default();
        lan_services(&mut store, &[("web", "  lan: {}"), ("plain", "")]);
        let batch = |name: &str, spec: &str| {
            let mut other = Store::default();
            lan_services(&mut other, &[(name, spec)]);
            other.list(Some("Service")).cloned().collect::<Vec<_>>()
        };
        // Itself again, and a Service with no LAN name, are fine.
        assert!(lan_admitted(&store, &batch("web", "  lan: {}")).is_ok());
        assert!(lan_admitted(&store, &batch("plain", "")).is_ok());
        assert!(lan_admitted(&store, &batch("other", "  lan: { name: free }")).is_ok());
        // Another's, by its name or by one it gives.
        let err = lan_admitted(&store, &batch("other", "  lan: { name: web }")).unwrap_err();
        assert!(err.contains("web.kith.local") && err.contains("already taken"), "{err}");
        // It says the name is taken, not by whom nor in which namespace.
        assert!(
            !err.contains("another Service") && !err.contains("Service/default/web"),
            "{err}"
        );
        let taken = batch("web", "  lan: {}");
        let mut other_namespace = taken.clone();
        other_namespace[0].metadata.namespace = Some("team".into());
        let err = lan_admitted(&store, &other_namespace).unwrap_err();
        assert!(err.contains("already taken") && !err.contains("default"), "{err}");
        // Two in one Apply.
        let mut both = batch("one", "  lan: { name: same }");
        both.extend(batch("two", "  lan: { name: same }"));
        assert!(lan_admitted(&Store::default(), &both).is_err());
    }

    /// The mDNS resolver serves only leaves of the public mDNS root. A client that trusts
    /// only the LAN root verifies it for its name, and not for another, and the cluster's own CA
    /// is no help; where no certificate is held the handshake fails; and no authority is asked.
    #[tokio::test]
    async fn https_for_a_lan_host_is_served_from_the_mdns_root() {
        use crate::pki::lan::{Lan, trusting};
        let lan = Lan::create().unwrap();
        let mut store = Store::default();
        let prefix = kith_mesh::prefix(b"ca");
        lan_services(&mut store, &[("web", "  lan: {}")]);
        let (at, serving, web) = open_443_with(Limits::new(8, 8)).await;
        // Nothing made yet: no order for an authority (a LAN name is the LAN CA's), and no certificate.
        let (wanting, account, naming) = look(&store, prefix, &web, false);
        assert!(wanting.is_empty(), "no order for a LAN name");
        assert!(account.is_none(), "no ACME account for a LAN name");
        assert!(naming.is_empty(), "no name to say for a LAN name");
        let connect = |config: rustls::ClientConfig, name: &'static str| async move {
            let tcp = TcpStream::connect(at).await.unwrap();
            let name = rustls::pki_types::ServerName::try_from(name).unwrap();
            let connected = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp);
            tokio::time::timeout(Duration::from_secs(10), connected)
                .await
                .unwrap()
                .is_ok()
        };
        assert!(!connect(trusting(&lan.cert), "web.kith.local").await);

        store
            .apply(tls_resource(LAN_CA, json!({ "ca.crt": lan.cert })).unwrap())
            .unwrap();
        // A valid certificate from a different root must never enter the resolver.
        let other = Lan::create().unwrap();
        let (chain, key) = other.issue("web").unwrap();
        let wrong = json!({ "tls.crt": chain, "tls.key": key });
        store
            .apply(tls_resource("Secret/default/tls-web.kith.local", wrong).unwrap())
            .unwrap();
        look(&store, prefix, &web, false);
        assert!(!connect(trusting(&other.cert), "web.kith.local").await);

        let (chain, key) = lan.issue("web").unwrap();
        let held = json!({ "tls.crt": chain, "tls.key": key });
        store
            .apply(tls_resource("Secret/default/tls-web.kith.local", held).unwrap())
            .unwrap();
        let (wanting, _, naming) = look(&store, prefix, &web, false);
        assert!(wanting.is_empty());
        // (The status then says which Secret serves it.)
        assert_eq!(naming.len(), 1);
        assert_eq!(naming[0].1["secret"], "Secret/default/tls-web.kith.local");
        assert!(connect(trusting(&lan.cert), "web.kith.local").await);
        assert!(!connect(trusting(&lan.cert), "other.kith.local").await);
        assert!(!connect(trusting(&Lan::create().unwrap().cert), "web.kith.local").await);
        let cluster_ca = crate::pki::Ca::create().unwrap();
        assert!(!connect(trusting(&cluster_ca.cert), "web.kith.local").await);
        serving.abort();
    }

    /// In a worker's view (which keeps no history to say which came first) a host two Services
    /// claim goes by what the leader wrote in their status: one it has not reported on yet is
    /// not served, so the worker never serves the one the leader then refuses.
    #[test]
    fn in_a_view_a_host_two_services_claim_goes_by_the_leaders_word() {
        let mut store = Store::default();
        let service = |name: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name} }}\nspec:\n  \
                 selector: {{ app: {name} }}\n  ports: [{{ port: 80 }}]\n  expose: {{ host: shop.example.org, via: edge }}\n---\n"
            )
        };
        for resource in Resource::from_source(&(service("a") + &service("b"))).unwrap() {
            store.put(resource.unwrap());
        }
        let prefix = kith_mesh::prefix(b"ca");
        let served = |store: &Store| {
            exposed_in(store, prefix, true, now())
                .0
                .get("shop.example.org")
                .map(|of| of.service.clone())
        };
        // Neither reported on yet: neither is served.
        assert_eq!(served(&store), None);
        // The leader reported on b, and refused a (b came first): b, though a sorts first.
        let mut b = store.get("Service/default/b").unwrap().clone();
        b.status = Some(json!({ "address": "fd00::1", "expose": null }));
        store.put(b);
        assert_eq!(served(&store).as_deref(), Some("Service/default/b"));
        let mut a = store.get("Service/default/a").unwrap().clone();
        let refused = "the host shop.example.org is already exposed by Service/default/b";
        a.status = Some(json!({ "address": "fd00::2", "expose": { "state": "refused", "message": refused } }));
        store.put(a);
        assert_eq!(served(&store).as_deref(), Some("Service/default/b"));
        // One Service alone on its host is served before the leader says anything of it.
        store.delete("Service/default/b").unwrap();
        let mut a = store.get("Service/default/a").unwrap().clone();
        a.status = None;
        store.put(a);
        assert_eq!(served(&store).as_deref(), Some("Service/default/a"));
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_connection_is_cut_and_one_that_moves_bytes_is_not() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (ours, mut theirs) = tokio::io::duplex(64);
        let (mut read, mut write) = tokio::io::split(Idle::new(ours, Duration::from_secs(2), None));
        let reader = tokio::spawn(async move { read.read_u8().await });
        // Bytes written to the client keep it open past the idle time...
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            write.write_all(b"x").await.unwrap();
            assert!(!reader.is_finished());
        }
        // ...and then nothing for the time cuts it.
        let cut = tokio::time::timeout(Duration::from_secs(10), reader)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cut.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(theirs.read_u8().await.unwrap(), b'x');

        // On port 80 bytes buy no time.
        let (ours, _theirs) = tokio::io::duplex(64);
        let (mut read, mut write) = tokio::io::split(Idle::lasting(ours, Duration::from_millis(300), None));
        let reader = tokio::spawn(async move { read.read_u8().await });
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = write.write_all(b"x").await;
        }
        assert_eq!(reader.await.unwrap().unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    /// A connection to an IPv4 Service address (the dual-stack listener's, IPv4-mapped) goes to the
    /// Services, and one to any other IPv4 address (a public client's) stays with the ingress (T-1759).
    #[test]
    fn a_connection_to_a_v4_service_address_is_for_the_services() {
        let prefix = kith_mesh::prefix(b"ca");
        let me = kith_mesh::node_address(prefix, "node-a");
        let range: kith_mesh::pod::Range = "100.87.0.0/16".parse().unwrap();
        let mapped = |text: &str| {
            std::net::SocketAddrV6::new(text.parse::<std::net::Ipv4Addr>().unwrap().to_ipv6_mapped(), 443, 0, 0)
        };
        assert!(for_services(mapped("100.87.0.5"), prefix, me, Some(&range)));
        assert!(
            !for_services(mapped("203.0.113.7"), prefix, me, Some(&range)),
            "a public client is the ingress's"
        );
        assert!(
            !for_services(mapped("100.87.0.5"), prefix, me, None),
            "with no Service range, none is"
        );
        let peer = kith_mesh::node_address(prefix, "node-b");
        assert!(for_services(
            std::net::SocketAddrV6::new(peer, 443, 0, 0),
            prefix,
            me,
            Some(&range)
        ));
        assert!(!for_services(
            std::net::SocketAddrV6::new(me, 443, 0, 0),
            prefix,
            me,
            Some(&range)
        ));
    }

    #[test]
    fn only_a_node_that_serves_or_leads_looks() {
        // (serves, worker, leading)
        assert!(looks(true, false, false) && looks(true, true, false) && looks(false, false, true));
        // A control node that follows and serves nothing, and a worker that serves nothing
        // (a worker never leads; a view that says it does is no reason to look).
        assert!(!looks(false, false, false) && !looks(false, true, false) && !looks(false, true, true));
    }

    #[test]
    fn acme_leaves_an_unmanaged_secret_at_the_host_name_alone() {
        let host = "shop.example.org";
        let mut store = Store::default();
        let service = Resource::from_source(&exposed_service("shop", host))
            .unwrap()
            .remove(0)
            .unwrap();
        store.apply(service).unwrap();
        let prefix = kith_mesh::prefix(b"ca");
        let web = Web::default();
        let (wanting, _, _) = look(&store, prefix, &web, false);
        assert_eq!(wanting.len(), 1, "a missing certificate can be issued");
        let key = tls_secret(host, &wanting[0].1);
        let manual = tls_resource(&key, json!({"note": "operator-managed"})).unwrap();
        store.apply(manual).unwrap();
        let (wanting, _, _) = look(&store, prefix, &web, false);
        assert!(wanting.is_empty(), "a name alone does not transfer Secret ownership");
        let candidate = issued(&key, json!({"note": "issued"}), 0).unwrap();
        assert!(check_certificate_write(&store, prefix, &candidate).is_err());
        assert!(store.apply(candidate).is_err(), "a concurrent create wins");
        assert_eq!(store.get(&key).unwrap().spec["data"]["note"], "operator-managed");
    }

    #[test]
    fn acme_renews_the_revision_it_issued_and_leaves_a_later_edit_alone() {
        let host = "shop.example.org";
        let mut store = Store::default();
        let service = Resource::from_source(&exposed_service("shop", host))
            .unwrap()
            .remove(0)
            .unwrap();
        store.apply(service).unwrap();
        let prefix = kith_mesh::prefix(b"ca");
        let of = exposed(&store, prefix).0.remove(host).unwrap();
        let key = tls_secret(host, &of);
        assert_eq!(acme_revision(&store, &of, &key), Some(0));
        let first = issued(&key, json!({"note": "first"}), 0).unwrap();
        check_certificate_write(&store, prefix, &first).unwrap();
        store.apply(first).unwrap();
        assert_eq!(acme_revision(&store, &of, &key), Some(1));
        let next = issued(&key, json!({"note": "renewed"}), 1).unwrap();
        check_certificate_write(&store, prefix, &next).unwrap();
        store.apply(next).unwrap();
        assert_eq!(acme_revision(&store, &of, &key), Some(2));
        let pending = issued(&key, json!({"note": "third"}), 2).unwrap();
        let mut manual = store.get(&key).unwrap().clone();
        manual.spec["data"]["note"] = json!("edited");
        store.apply(manual).unwrap();
        assert_eq!(acme_revision(&store, &of, &key), None);
        assert!(check_certificate_write(&store, prefix, &pending).is_err());
        assert!(store.apply(pending).is_err());
        assert_eq!(store.get(&key).unwrap().spec["data"]["note"], "edited");
    }

    #[test]
    fn acme_honors_an_older_issuance_until_the_secret_is_replaced() {
        let host = "shop.example.org";
        let mut store = Store::default();
        let service = Resource::from_source(&exposed_service("shop", host))
            .unwrap()
            .remove(0)
            .unwrap();
        store.apply(service).unwrap();
        let prefix = kith_mesh::prefix(b"ca");
        let of = exposed(&store, prefix).0.remove(host).unwrap();
        let key = tls_secret(host, &of);
        let cert = |from: &str| tls_resource(&key, json!({"tls.crt": from})).unwrap();
        store.at(Some(10));
        store.apply(cert("first")).unwrap();
        store
            .set_status(
                &of.service,
                Some(json!({"tls": {
                    "source": "acme", "secret": key, "at": 11, "state": "ready"
                }})),
            )
            .unwrap();
        assert_eq!(acme_revision(&store, &of, &key), Some(1));
        // The older status clock has only whole seconds. A replacement
        // in the same second cannot be identified as the issued revision.
        store.at(Some(11));
        store.apply(cert("same second edit")).unwrap();
        assert_eq!(acme_revision(&store, &of, &key), None);
        assert!(check_certificate_write(&store, prefix, &issued(&key, json!({}), 2).unwrap()).is_err());
        store.at(Some(15));
        store.apply(cert("edited")).unwrap();
        assert_eq!(acme_revision(&store, &of, &key), None);
        store
            .set_status(
                &of.service,
                Some(json!({"tls": {
                    "source": "acme", "secret": key, "at": 20, "issuedAt": 11, "state": "error"
                }})),
            )
            .unwrap();
        assert_eq!(
            acme_revision(&store, &of, &key),
            None,
            "a retry does not acquire ownership"
        );
    }

    #[test]
    fn a_certificate_applied_by_hand_is_named_in_the_status() {
        let mut params = rcgen::CertificateParams::new(vec!["shop.example.org".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2999, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        let data = json!({ "tls.crt": certificate.pem(), "tls.key": key.serialize_pem() });
        let secret = json!({ "apiVersion": "kith.dev/v1", "kind": "Secret",
                             "metadata": { "name": "tls-shop.example.org", "namespace": "shop" }, "spec": { "data": data } });
        let service = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: web, namespace: shop }\nspec:\n  \
                       selector: { app: web }\n  ports: [{ port: 8080 }]\n  \
                       expose: { host: shop.example.org, via: edge, proxyProtocol: true }\n";
        let mut store = Store::default();
        store
            .apply(Resource::from_source(service).unwrap().remove(0).unwrap())
            .unwrap();
        let prefix = kith_mesh::prefix(b"ca");
        let web = Web::default();
        // No certificate: it is wanted, and nothing is named.
        let (wanting, _, naming) = look(&store, prefix, &web, false);
        assert_eq!((wanting.len(), naming.len()), (1, 0));
        assert!(wanting[0].1.proxy);
        // (Only a Service that asks gets the line.)
        let quiet = Resource::from_source(&service.replace("proxyProtocol: true", "proxyProtocol: false"));
        let mut other = store.clone();
        other.apply(quiet.unwrap().remove(0).unwrap()).unwrap();
        assert!(!look(&other, prefix, &web, false).0[0].1.proxy);
        // One applied by hand: not wanted, and the status is to name its Secret.
        store.apply(serde_json::from_value(secret).unwrap()).unwrap();
        let (wanting, _, naming) = look(&store, prefix, &web, false);
        assert!(wanting.is_empty());
        assert_eq!(naming.len(), 1);
        let (to, said) = &naming[0];
        assert_eq!(to, "Service/shop/web");
        assert_eq!(said["secret"], "Secret/shop/tls-shop.example.org");
        assert_eq!(said["state"], "ready");
        // Once the status says so, it is not said again.
        store.set_status(to, Some(json!({ "tls": said }))).unwrap();
        assert!(look(&store, prefix, &web, false).2.is_empty());
    }

    /// A Service with a public host and a LAN name has one `status.tls`. Both Secrets good: the
    /// status settles on one of them, and says nothing more. And while the public host's order
    /// failed, the good LAN certificate does not say `ready` over its error (T-1759).
    #[test]
    fn a_service_with_a_public_host_and_a_lan_name_has_one_tls_status() {
        use crate::pki::lan::Lan;
        let mut params = rcgen::CertificateParams::new(vec!["shop.example.org".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2999, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        let public = json!({ "tls.crt": certificate.pem(), "tls.key": key.serialize_pem() });
        let lan = Lan::create().unwrap();
        let (chain, lan_key) = lan.issue("web").unwrap();
        let held = json!({ "tls.crt": chain, "tls.key": lan_key });
        let spec = "  expose: { host: shop.example.org, via: edge }\n  lan: {}";
        let prefix = kith_mesh::prefix(b"ca");
        let web = Web::default();

        let mut store = Store::default();
        lan_services(&mut store, &[("web", spec)]);
        store
            .apply(tls_resource(LAN_CA, json!({ "ca.crt": lan.cert })).unwrap())
            .unwrap();
        store
            .apply(tls_resource("Secret/default/tls-web.kith.local", held.clone()).unwrap())
            .unwrap();
        store
            .apply(tls_resource("Secret/default/tls-shop.example.org", public).unwrap())
            .unwrap();
        // (As `run` does: each line said is set, in order.)
        for (service, said) in look(&store, prefix, &web, false).2 {
            store.set_status(&service, Some(json!({ "tls": said }))).unwrap();
        }
        let (wanting, _, naming) = look(&store, prefix, &web, false);
        assert!(wanting.is_empty());
        assert!(naming.is_empty(), "the status settles on one Secret: {naming:?}");

        // The public host's order failed: its error stays, and the LAN name does not say `ready` over it.
        let mut failing = Store::default();
        lan_services(&mut failing, &[("web", spec)]);
        failing
            .apply(tls_resource(LAN_CA, json!({ "ca.crt": lan.cert })).unwrap())
            .unwrap();
        failing
            .apply(tls_resource("Secret/default/tls-web.kith.local", held).unwrap())
            .unwrap();
        let error = json!({ "state": "error", "message": "order failed", "at": 1 });
        failing
            .set_status("Service/default/web", Some(json!({ "tls": error })))
            .unwrap();
        let (_, _, naming) = look(&failing, prefix, &web, false);
        assert!(
            naming.is_empty(),
            "the LAN name says nothing over the public host's error: {naming:?}"
        );
    }

    #[test]
    fn proxy_protocol_lines() {
        let at = |text: &str| text.parse::<SocketAddr>().unwrap();
        let line = proxy_line(at("203.0.113.7:51000"), at("192.0.2.1:443"));
        assert_eq!(line, "PROXY TCP4 203.0.113.7 192.0.2.1 51000 443\r\n");
        let line = proxy_line(at("[2001:db8::7]:51000"), at("[2001:db8::1]:443"));
        assert_eq!(line, "PROXY TCP6 2001:db8::7 2001:db8::1 51000 443\r\n");
        // (A v4 client of the dual-stack socket shows as a mapped address.)
        let line = proxy_line(at("[::ffff:203.0.113.7]:51000"), at("[::ffff:192.0.2.1]:443"));
        assert_eq!(line, "PROXY TCP4 203.0.113.7 192.0.2.1 51000 443\r\n");
        let line = proxy_line(at("203.0.113.7:51000"), at("[2001:db8::1]:443"));
        assert_eq!(line, "PROXY UNKNOWN\r\n");
    }

    #[tokio::test]
    async fn proxy_protocol_line_comes_before_the_clients_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // The backend, over loopback, reads all it is sent; the client sends "GET /".
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = backend.local_addr().unwrap();
        for line in [Some("PROXY TCP4 203.0.113.7 192.0.2.1 51000 443\r\n".to_string()), None] {
            let (mut client, theirs) = tokio::io::duplex(64);
            let mut service = TcpStream::connect(to).await.unwrap();
            let (mut seen, _) = backend.accept().await.unwrap();
            let wanted = line.clone().unwrap_or_default() + "GET /";
            let carried = {
                let mut theirs = theirs;
                tokio::spawn(async move { carry(&mut theirs, &mut service, line).await })
            };
            client.write_all(b"GET /").await.unwrap();
            client.shutdown().await.unwrap();
            let mut got = String::new();
            seen.read_to_string(&mut got).await.unwrap();
            assert_eq!(got, wanted);
            drop(seen);
            let _ = carried.await;
        }
    }

    #[tokio::test]
    async fn port_80_takes_so_many_connections_at_a_time() {
        use axum::serve::Listener;
        use tokio::io::AsyncReadExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let (strays, _kept) = mpsc::unbounded_channel();
        let me = Ipv6Addr::LOCALHOST;
        let door = Door {
            listener,
            prefix: kith_mesh::prefix(b"ca"),
            me,
            strays,
        };
        let mut capped = Capped(door, Limits::new(1, 100));
        let first = TcpStream::connect(at).await.unwrap();
        let (held, _) = capped.accept().await;
        // With the room full, the next client is hung up on, and the one after it, with
        // the room free again, is taken.
        let mut second = TcpStream::connect(at).await.unwrap();
        let next = tokio::spawn(async move {
            let taken = capped.accept().await;
            (capped, taken)
        });
        let hung_up = tokio::time::timeout(Duration::from_secs(5), second.read_u8())
            .await
            .unwrap();
        assert!(hung_up.is_err());
        drop(held);
        let _third = TcpStream::connect(at).await.unwrap();
        let (_, (taken, _)) = tokio::time::timeout(Duration::from_secs(5), next)
            .await
            .unwrap()
            .unwrap();
        drop((taken, first));
    }

    /// Port 443 on loopback with `limits`; the task that serves it.
    async fn open_443(limits: Limits) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let (at, serving, _) = open_443_with(limits).await;
        (at, serving)
    }

    /// The same, and what it serves.
    async fn open_443_with(limits: Limits) -> (SocketAddr, tokio::task::JoinHandle<()>, Arc<Web>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let (strays, _kept) = mpsc::unbounded_channel();
        let door = Door {
            listener,
            prefix: kith_mesh::prefix(b"ca"),
            me: Ipv6Addr::LOCALHOST,
            strays,
        };
        let web = Arc::new(Web::default());
        let tls = TlsAcceptor::from(crate::pki::ingress_config(web.certificates.clone()).unwrap());
        (at, tokio::spawn(secure(door, tls, web.clone(), limits)), web)
    }

    /// Is the connection hung up on (not held open) within a moment?
    async fn hung_up(client: &mut TcpStream) -> bool {
        use tokio::io::AsyncReadExt;
        let read = tokio::time::timeout(Duration::from_millis(400), client.read_u8()).await;
        read.is_ok()
    }

    #[tokio::test]
    async fn port_443_takes_so_many_connections_at_a_time() {
        let (at, task) = open_443(Limits::new(1, 100)).await;
        let first = TcpStream::connect(at).await.unwrap();
        // With the room full, the next client is hung up on...
        let mut second = TcpStream::connect(at).await.unwrap();
        assert!(hung_up(&mut second).await);
        // ...and once the room is free again, one is taken (and held, silent as it is,
        // until the hello time runs out).
        drop(first);
        let mut taken = false;
        for _ in 0..30 {
            let mut client = TcpStream::connect(at).await.unwrap();
            if !hung_up(&mut client).await {
                taken = true;
                break;
            }
        }
        assert!(taken);
        task.abort();
    }

    #[tokio::test]
    async fn port_443_takes_so_many_connections_from_one_source() {
        // Everyone here is 127.0.0.1: two at a time, however much room there is.
        let (at, task) = open_443(Limits::new(100, 2)).await;
        let held = [
            TcpStream::connect(at).await.unwrap(),
            TcpStream::connect(at).await.unwrap(),
        ];
        let mut third = TcpStream::connect(at).await.unwrap();
        assert!(hung_up(&mut third).await);
        drop(held);
        let mut taken = false;
        for _ in 0..30 {
            let mut client = TcpStream::connect(at).await.unwrap();
            if !hung_up(&mut client).await {
                taken = true;
                break;
            }
        }
        assert!(taken);
        task.abort();
    }

    #[test]
    fn a_source_over_its_limit_is_refused_while_others_connect() {
        let at = |text: &str| text.parse::<SocketAddr>().unwrap();
        let limits = Limits::new(10, 2);
        let (a1, a2) = (
            limits.take(at("203.0.113.7:1000").ip()),
            limits.take(at("203.0.113.7:1001").ip()),
        );
        assert!(a1.is_some() && a2.is_some());
        // The same address (v4 on a dual-stack socket too) is over; another is not.
        assert!(limits.take(at("203.0.113.7:1002").ip()).is_none());
        assert!(limits.take(at("[::ffff:203.0.113.7]:1003").ip()).is_none());
        let other = limits.take(at("203.0.113.8:1000").ip());
        assert!(other.is_some());
        // A v6 client has a /64 to itself, so its other addresses are the same source.
        let (b1, b2) = (
            limits.take(at("[2001:db8:0:1::1]:1").ip()),
            limits.take(at("[2001:db8:0:1::2]:1").ip()),
        );
        assert!(b1.is_some() && b2.is_some());
        assert!(limits.take(at("[2001:db8:0:1::3]:1").ip()).is_none());
        assert!(limits.take(at("[2001:db8:0:2::1]:1").ip()).is_some());
        // One that goes frees its place, and the room is still counted too.
        drop(a1);
        assert!(limits.take(at("203.0.113.7:1004").ip()).is_some());
        // On the mesh a source is a node's /80: two nodes in one /64 are two sources.
        let nodes = Limits::new(10, 1).per_node();
        let n1 = nodes.take(at("[fd00:0:0:1:aaaa::1]:1").ip());
        assert!(n1.is_some() && nodes.take(at("[fd00:0:0:1:aaaa::2]:1").ip()).is_none());
        assert!(nodes.take(at("[fd00:0:0:1:bbbb::1]:1").ip()).is_some());
        let full = Limits::new(1, 5);
        let _one = full.take(at("203.0.113.7:1").ip());
        assert!(full.take(at("203.0.113.9:1").ip()).is_none());
        // (And a refusal for want of room does not keep a count against its source.)
        drop(_one);
        assert!(full.take(at("203.0.113.9:1").ip()).is_some());
    }

    /// Limits for the people: a peer is its own address (never its /64), and what is counted
    /// is no bigger than the room, so a flood of new sources cannot grow it.
    #[test]
    fn people_serving_limits_count_each_address_and_bound_their_table() {
        let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
        let limits = Limits::new(100, 2).per_address();
        let held: Vec<_> = ["fd00:0:0:1::1", "fd00:0:0:1::1", "fd00:0:0:1::2", "fd00:0:0:1::2"]
            .into_iter()
            .map(|from| limits.take(ip(from)))
            .collect();
        assert!(held.iter().all(Option::is_some), "two peers of one /64 count apart");
        assert!(limits.take(ip("fd00:0:0:1::1")).is_none() && limits.take(ip("fd00:0:0:1::2")).is_none());
        assert!(limits.take(ip("fd00:0:0:1::3")).is_some());
        // A flood of new sources: the table never holds more than the room.
        let small = Limits::new(4, 1).per_address();
        let places: Vec<_> = (0..200u32)
            .filter_map(|n| small.take(ip(&format!("fd00:0:0:1::{n:x}"))))
            .collect();
        assert_eq!(places.len(), 4);
        assert!(small.sources.lock().unwrap().len() <= 4);
        drop(places);
        assert!(small.sources.lock().unwrap().is_empty());
    }

    #[test]
    fn the_older_service_keeps_a_host_two_claim() {
        let service = |name: &str, port: u16, host: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name} }}\nspec:\n  \
                 selector: {{ app: {name} }}\n  ports: [{{ port: {port} }}]\n  expose: {{ host: {host}, via: edge }}\n"
            )
        };
        let mut store = Store::default();
        let mut apply = |at: u64, source: String| {
            store.at(Some(at));
            store
                .apply(Resource::from_source(&source).unwrap().remove(0).unwrap())
                .unwrap();
        };
        // "z" is the older one, though "a" comes first by key; an edit to "z" later does not make it newer.
        apply(100, service("z", 80, "shop.example.org"));
        apply(200, service("a", 80, "Shop.example.org"));
        apply(300, service("z", 81, "shop.example.org"));
        let (hosts, refused) = exposed(&store, kith_mesh::prefix(b"ca"));
        assert_eq!(hosts["shop.example.org"].service, "Service/default/z");
        let said = "the host shop.example.org is already exposed by Service/default/z";
        assert_eq!(
            refused,
            BTreeMap::from([("Service/default/a".to_string(), said.to_string())])
        );
    }

    /// The Service made first has a host two name, however often it is edited after and
    /// whatever of its history is trimmed: the store says when each was first made.
    #[test]
    fn exposed_host_stays_with_the_service_made_first_after_150_edits_and_a_restart() {
        use kith_store::Command;
        let host = "shop.example.org";
        let service = |name: &str, port: u16| {
            let source = format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name} }}\nspec:\n  \
                 selector: {{ app: {name} }}\n  ports: [{{ port: {port} }}]\n  expose: {{ host: {host}, via: edge }}\n"
            );
            Resource::from_source(&source).unwrap().remove(0).unwrap()
        };
        // The log: "z" is made, then "a" names its host, then "z" is edited 150 times.
        let written = |marked: bool| {
            let mut store = Store::default();
            let mut index = 0;
            let mut run = |store: &mut Store, command: Command| {
                index += 1;
                store.entry(index);
                kith_store::run(store, command).unwrap();
            };
            let apply = |service: Resource, at: u64| Command::Apply {
                resources: vec![service],
                at,
            };
            if marked {
                run(&mut store, Command::Mark);
            }
            run(&mut store, apply(service("z", 80), 100));
            run(&mut store, apply(service("a", 80), 200));
            for edit in 1..=150 {
                run(&mut store, apply(service("z", 80 + edit), 300 + u64::from(edit)));
            }
            store
        };
        let holder = |store: &Store| {
            let (hosts, refused) = exposed(store, kith_mesh::prefix(b"ca"));
            (hosts[host].service.clone(), refused)
        };
        let refused = |loser: &str, holder: &str| {
            let said = format!("the host {host} is already exposed by Service/default/{holder}");
            BTreeMap::from([(format!("Service/default/{loser}"), said)])
        };
        let store = written(true);
        // (All the store keeps of "z" is newer than "a" by now.)
        assert!(store.history("Service/default/z").unwrap()[0].at > 200);
        assert_eq!(holder(&store), ("Service/default/z".to_string(), refused("a", "z")));
        // Every node started again reads the store from its snapshot: the same.
        let read: Store = serde_json::from_slice(&serde_json::to_vec(&store).unwrap()).unwrap();
        assert_eq!(holder(&read), ("Service/default/z".to_string(), refused("a", "z")));
        // Deleted, "z" gives the host up, and made again it is the newer one.
        let mut gone = read.clone();
        gone.delete("Service/default/z").unwrap();
        gone.entry(1000);
        gone.at(Some(50));
        gone.apply(service("z", 80)).unwrap();
        assert_eq!(holder(&gone), ("Service/default/a".to_string(), refused("z", "a")));

        // A store not marked (a member's kithd is from before) orders as it did: by the
        // oldest revision kept, so there "a" has the host after those edits. Marked then,
        // what there was keeps that order: SECURITY.md says to keep such a host by its Namespace.
        let mut before = written(false);
        assert_eq!(holder(&before), ("Service/default/a".to_string(), refused("z", "a")));
        kith_store::run(&mut before, Command::Mark).unwrap();
        assert_eq!(holder(&before), ("Service/default/a".to_string(), refused("z", "a")));
    }

    /// Whoever may write a Service in one namespace could otherwise take a host another
    /// namespace means to serve, by being there first: a Namespace names the hosts that
    /// are its own, and then exposes only those.
    #[test]
    fn reserved_hosts_are_exposed_by_their_namespace_alone() {
        let mut store = Store::default();
        let apply = |store: &mut Store, at: u64, source: String| {
            store.at(Some(at));
            let resource = Resource::from_source(&source).unwrap().remove(0);
            resource
                .map_err(|e| e.msg)
                .and_then(|resource| store.apply(resource).map_err(|e| e.to_string()))
        };
        let namespace = |name: &str, hosts: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: {{ name: {name} }}\nspec: {{ hosts: {hosts} }}\n"
            )
        };
        let service = |namespace: &str, name: &str, host: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name}, namespace: {namespace} }}\nspec:\n  \
                 selector: {{ app: {name} }}\n  ports: [{{ port: 80 }}]\n  expose: {{ host: {host}, via: edge }}\n"
            )
        };
        // The one who was there first, and the namespace the host is kept for.
        apply(&mut store, 100, service("other", "squat", "shop.example.org")).unwrap();
        apply(&mut store, 200, namespace("shop", "['*.Example.org', example.org]")).unwrap();
        apply(&mut store, 300, service("shop", "web", "Shop.example.org")).unwrap();
        apply(&mut store, 300, service("shop", "apex", "example.org")).unwrap();
        apply(&mut store, 300, service("shop", "stray", "stray.example.net")).unwrap();
        // A namespace that names none exposes what nobody keeps.
        apply(&mut store, 300, namespace("other", "[]")).unwrap();
        apply(&mut store, 300, service("other", "free", "free.example.net")).unwrap();
        apply(&mut store, 300, service("other", "near", "badexample.org")).unwrap();
        apply(&mut store, 300, service("nowhere", "deep", "a.b.example.org")).unwrap();

        let (hosts, refused) = exposed(&store, kith_mesh::prefix(b"ca"));
        let served: BTreeMap<&str, &str> = hosts
            .iter()
            .map(|(host, to)| (host.as_str(), to.service.as_str()))
            .collect();
        assert_eq!(
            served,
            BTreeMap::from([
                ("badexample.org", "Service/other/near"),
                ("example.org", "Service/shop/apex"),
                ("free.example.net", "Service/other/free"),
                ("shop.example.org", "Service/shop/web"),
            ])
        );
        let said = |service: &str| refused[service].as_str();
        assert_eq!(
            said("Service/other/squat"),
            "the host shop.example.org is kept for the namespace shop (its Namespace's hosts)"
        );
        assert_eq!(
            said("Service/nowhere/deep"),
            "the host a.b.example.org is kept for the namespace shop (its Namespace's hosts)"
        );
        assert_eq!(
            said("Service/shop/stray"),
            "the namespace shop exposes only its Namespace's hosts (*.example.org, example.org), and stray.example.net \
             is not one"
        );
        assert_eq!(refused.len(), 3);

        // What is no host, or a pattern of some other kind, is refused when applied.
        for hosts in [
            "['*']",
            "['*.*.example.org']",
            "['shop.*.org']",
            "['203.0.113.7']",
            "['a b']",
            "['']",
        ] {
            let said = apply(&mut store, 400, namespace("bad", hosts)).unwrap_err();
            assert!(said.contains("hosts"), "{hosts}: {said}");
        }
    }

    #[test]
    fn a_host_acme_would_refuse_is_refused() {
        let hosts = [
            ("ip", "203.0.113.7"),
            ("num", "2130706433"),
            ("dash", "-shop.example.org"),
            ("dashed", "shop-.example.org"),
            ("ok", "shop.example.org"),
        ];
        let service = |name: &str, host: &str| {
            let source = format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name} }}\nspec:\n  \
                 selector: {{ app: {name} }}\n  ports: [{{ port: 80 }}]\n  expose: {{ host: '{host}', via: edge }}\n"
            );
            Resource::from_source(&source).unwrap().remove(0)
        };
        // Applying one is refused...
        let mut store = Store::default();
        for (name, host) in hosts {
            let said = service(name, host).map_err(|e| e.msg).err();
            let said = said.or_else(|| store.apply(service(name, host).unwrap()).err().map(|e| e.to_string()));
            assert_eq!(said.is_some(), name != "ok", "{name}: {said:?}");
            assert!(said.is_none_or(|said| said.contains("expose.host")));
        }
        // ...and one stored before that was (here: the same names, the hosts put in after) is
        // not ordered for, and says why.
        let mut store = Store::default();
        for (name, _) in hosts {
            store.apply(service(name, "shop.example.org").unwrap()).unwrap();
        }
        let mut stored = serde_json::to_value(&store).unwrap();
        for (name, host) in hosts {
            let key = format!("Service/default/{name}");
            stored["resources"][&key][0]["resource"]["spec"]["expose"]["host"] = host.into();
        }
        let store: Store = serde_json::from_value(stored).unwrap();
        let (hosts, refused) = exposed(&store, kith_mesh::prefix(b"ca"));
        assert_eq!(hosts.keys().collect::<Vec<_>>(), ["shop.example.org"]);
        for name in ["ip", "num", "dash", "dashed"] {
            let said = &refused[&format!("Service/default/{name}")];
            assert!(said.contains("expose.host"), "{name}: {said}");
        }
        assert_eq!(refused.len(), 4);
    }

    fn at(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn prefix(path: &str, to: SocketAddr) -> Route {
        let (path, exact) = (path.to_string(), false);
        Route { path, exact, to }
    }

    /// A host read as HTTP, its Service at `to`.
    fn routed(to: SocketAddr, routes: Vec<Route>, headers: &[(&'static str, &'static str)]) -> Exposed {
        let headers = headers
            .iter()
            .map(|(name, value)| (HeaderName::from_static(name), HeaderValue::from_static(value)));
        let (service, namespace) = ("Service/shop/web".to_string(), "shop".to_string());
        let (proxy, headers) = (false, headers.collect());
        Exposed {
            service,
            namespace,
            to,
            proxy,
            routes,
            headers,
            cluster: false,
            link: None,
        }
    }

    #[test]
    fn paths_are_matched_as_they_are_sent() {
        let exact = |path: &str, to| Route {
            exact: true,
            ..prefix(path, to)
        };
        let (api, admin, login, same, web) = (at(1), at(2), at(3), at(4), at(5));
        let routes = vec![
            prefix("/api", api),
            prefix("/api/admin", admin),
            exact("/login", login),
            exact("/api", same),
        ];
        let of = routed(web, routes, &[]);
        let cases = [
            ("/api/", Some(api)),
            ("/api/x", Some(api)),
            ("/api/admin/x", Some(admin)),
            ("/api/admin", Some(admin)),
            ("/api/administrator", Some(api)),
            // An exact path over a prefix as long.
            ("/api", Some(same)),
            ("/login", Some(login)),
            ("/login/", None),
            ("/apiary", None),
            ("/application", None),
            ("/", None),
            // Nothing decoded or folded: what is written another way is another path.
            ("//api", None),
            ("/%2fapi", None),
            ("/%2Fapi/x", None),
            ("/api%2fadmin", None),
            ("/API", None),
            ("/x/../api", None),
            ("/api/../login", Some(api)),
            ("/api/%2e%2e/login", Some(api)),
            ("/api/admin/../x", Some(admin)),
            ("*", None),
            ("", None),
        ];
        for (path, to) in cases {
            assert_eq!(of.route(path), to, "{path}");
        }
        // `/` is every path; with no paths at all, so is the Service of the host.
        let of = routed(web, vec![prefix("", web), prefix("/api", api)], &[]);
        assert_eq!(
            (of.route("/x"), of.route("/api/x"), of.route("*")),
            (Some(web), Some(api), None)
        );
        let plain = routed(web, Vec::new(), &[]);
        assert_eq!((plain.route("/anything"), plain.reads_http()), (Some(web), false));
        assert!(of.reads_http() && routed(web, Vec::new(), &[("x-env", "prod")]).reads_http());
    }

    #[test]
    fn a_hosts_paths_reach_services_of_its_namespace() {
        let mut store = Store::default();
        let source = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: web, namespace: shop }\nspec:\n  \
                      selector: { app: web }\n  ports: [{ port: 8080 }]\n  \
                      expose:\n    host: shop.example.org\n    via: edge\n    \
                      paths: [{ path: /api/, service: api, port: 9000 }, { path: /, service: web, port: 8080 }, \
                      { path: /health, exact: true, service: api, port: 9001 }]\n    \
                      headers: { X-Env: prod }\n";
        for resource in Resource::from_source(source).unwrap() {
            store.apply(resource.unwrap()).unwrap();
        }
        let prefix = kith_mesh::prefix(b"ca");
        let (hosts, refused) = exposed(&store, prefix);
        assert!(refused.is_empty());
        let to = |name, port| SocketAddr::new(kith_mesh::service_address(prefix, "shop", name).into(), port);
        let shop = &hosts["shop.example.org"];
        let routes = [
            Route {
                path: "/api".into(),
                exact: false,
                to: to("api", 9000),
            },
            Route {
                path: String::new(),
                exact: false,
                to: to("web", 8080),
            },
            Route {
                path: "/health".into(),
                exact: true,
                to: to("api", 9001),
            },
        ];
        assert_eq!(shop.routes, routes);
        let env = (HeaderName::from_static("x-env"), HeaderValue::from_static("prod"));
        assert_eq!(shop.headers, [env]);
        assert_eq!(shop.route("/api"), Some(to("api", 9000)));
    }

    /// What a test's Service was sent, byte for byte, as it reads it.
    struct Seen<T>(T, Arc<Mutex<Vec<u8>>>);

    impl<T: AsyncRead + Unpin> AsyncRead for Seen<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let polled = Pin::new(&mut self.0).poll_read(cx, buf);
            self.1.lock().unwrap().extend_from_slice(&buf.filled()[before..]);
            polled
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for Seen<T> {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    /// A Service on loopback: what it was sent, and how many connections it took.
    struct Backend {
        at: SocketAddr,
        seen: Arc<Mutex<Vec<u8>>>,
        connections: Arc<std::sync::atomic::AtomicUsize>,
    }

    /// A Service named `name` that answers with what it was asked: the target, the headers
    /// kith sets (and two a client might), the size of the body. An upgrade to `echo` it
    /// takes, and sends back the four bytes it is sent after.
    async fn backend(name: &'static str) -> Backend {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = Backend {
            at: listener.local_addr().unwrap(),
            seen: Arc::default(),
            connections: Arc::default(),
        };
        let (seen, connections) = (backend.seen.clone(), backend.connections.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                connections.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let service = hyper::service::service_fn(move |mut request: Request<Incoming>| async move {
                    if request.headers().contains_key(header::UPGRADE) {
                        let upgraded = hyper::upgrade::on(&mut request);
                        tokio::spawn(async move {
                            let mut upgraded = TokioIo::new(upgraded.await.unwrap());
                            let mut four = [0; 4];
                            upgraded.read_exact(&mut four).await.unwrap();
                            upgraded.write_all(&four).await.unwrap();
                        });
                        let switching = axum::http::Response::builder()
                            .status(101)
                            .header(header::CONNECTION, "upgrade");
                        let switching = switching.header(header::UPGRADE, "websocket").body(Body::empty());
                        return Ok::<_, std::convert::Infallible>(switching.unwrap());
                    }
                    let said = |name: &str| {
                        let all = request.headers().get_all(name).iter();
                        let all: Vec<_> = all.map(|value| String::from_utf8_lossy(value.as_bytes())).collect();
                        if all.is_empty() { "-".to_string() } else { all.join("|") }
                    };
                    let names = [
                        "x-forwarded-for",
                        "x-forwarded-proto",
                        "x-forwarded-host",
                        "host",
                        "x-env",
                        "x-secret",
                        "x-real-ip",
                        "x_forwarded_for",
                    ];
                    let said: Vec<String> = names.iter().map(|name| said(name)).collect();
                    let text = format!("{name} {} {}", request.uri(), said.join(" "));
                    let body = axum::body::to_bytes(Body::new(request.into_body()), usize::MAX).await;
                    let size = body.map_or(0, |body| body.len());
                    Ok(Response::new(Body::from(format!("{text} body={size}"))))
                });
                let stream = TokioIo::new(Seen(stream, seen.clone()));
                let http = hyper::server::conn::http1::Builder::new();
                tokio::spawn(http.serve_connection(stream, service).with_upgrades());
            }
        });
        backend
    }

    /// `of` served as shop.example.org on loopback, under a certificate of a CA of the
    /// test's own; a client of it.
    async fn shop(
        of: Exposed,
    ) -> (
        impl AsyncFnMut() -> tokio_rustls::client::TlsStream<TcpStream>,
        Arc<Web>,
    ) {
        shop_with(of, Limits::new(100, 100)).await
    }

    async fn shop_with(
        of: Exposed,
        limits: Limits,
    ) -> (
        impl AsyncFnMut() -> tokio_rustls::client::TlsStream<TcpStream>,
        Arc<Web>,
    ) {
        let (at, _serving, web) = open_443_with(limits).await;
        let ca = crate::pki::Ca::create().unwrap();
        let (cert, key) = ca.issue("n1").unwrap();
        let certified = Arc::new(crate::pki::certified(&cert, &key, "kith").unwrap());
        web.certificates
            .0
            .lock()
            .unwrap()
            .insert("shop.example.org".into(), certified);
        web.hosts.lock().unwrap().insert("shop.example.org".into(), of);
        let tls = tokio_rustls::TlsConnector::from(Arc::new(crate::pki::client_config(&ca.cert, None, None).unwrap()));
        let connect = move || {
            let tls = tls.clone();
            async move {
                let name = rustls::pki_types::ServerName::try_from("shop.example.org").unwrap();
                tls.connect(name, TcpStream::connect(at).await.unwrap()).await.unwrap()
            }
        };
        (connect, web)
    }

    /// `request` sent on `stream`, and the answer's status and body (of its
    /// Content-Length), or None when the connection is closed first.
    async fn ask<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, request: &[u8]) -> Option<(u16, String)> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let answer = async {
            stream.write_all(request).await.ok()?;
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.ok()?);
            }
            let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
            let status = head[9..12].parse().unwrap();
            let length = head.lines().find_map(|line| line.strip_prefix("content-length:"));
            let mut body = vec![0; length.map_or(0, |length| length.trim().parse().unwrap())];
            stream.read_exact(&mut body).await.ok()?;
            Some((status, String::from_utf8(body).unwrap()))
        };
        tokio::time::timeout(Duration::from_secs(10), answer).await.unwrap()
    }

    /// A shared host on the real way in: nothing reaches its Service before the link, everything
    /// with the cookie does (which the Service is not sent), and the connection ends with the link.
    #[tokio::test]
    async fn a_shared_host_lets_through_who_has_its_link_until_it_ends() {
        let web = backend("web").await;
        let key = "a-key-as-kith-share-makes-one-of-32-bytes";
        let hash = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
        let mut of = routed(web.at, Vec::new(), &[]);
        of.link = Some(link::Link {
            key: crate::pki::hex(hash.as_ref()),
            until: now() + 3,
        });
        let (mut connect, _web) = shop(of).await;
        let mut client = connect().await;
        for path in ["/", "/?kith-share=no", &format!("/a?kith-share={key}")] {
            let request = format!("GET {path} HTTP/1.1\r\nHost: s\r\n\r\n");
            let (status, _) = ask(&mut client, request.as_bytes()).await.unwrap();
            assert_eq!(status, if path.contains(key) { 200 } else { 403 }, "{path}");
        }
        assert_eq!(web.connections.load(std::sync::atomic::Ordering::SeqCst), 0);
        let request = format!("GET /a HTTP/1.1\r\nHost: s\r\nCookie: __Host-kith-share={key}\r\n\r\n");
        let (status, said) = ask(&mut client, request.as_bytes()).await.unwrap();
        assert!(status == 200 && said.starts_with("web /a "), "{said}");
        // The link ends: the connection it kept open does too, and a new one is told so.
        let ended = tokio::time::timeout(Duration::from_secs(10), async {
            use tokio::io::AsyncReadExt;
            client.read(&mut [0; 16]).await
        });
        assert!(ended.await.expect("the connection ends").map_or(true, |read| read == 0));
        let mut client = connect().await;
        assert_eq!(ask(&mut client, request.as_bytes()).await.unwrap().0, 410);
        assert_eq!(web.connections.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// `kith delete` of a share ends it for who is in already: a kept connection, and a WebSocket.
    #[tokio::test]
    async fn a_shared_host_that_is_deleted_cuts_the_connections_it_let_in() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let web = backend("web").await;
        let key = "a-key-as-kith-share-makes-one-of-32-bytes";
        let hash = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
        let mut of = routed(web.at, vec![prefix("", web.at), prefix("/ws", web.at)], &[]);
        of.link = Some(link::Link {
            key: crate::pki::hex(hash.as_ref()),
            until: now() + 86_400,
        });
        let (mut connect, there) = shop(of).await;
        let cookie = format!("Cookie: __Host-kith-share={key}\r\n");
        let (mut kept, mut socket) = (connect().await, connect().await);
        let request = format!("GET /a HTTP/1.1\r\nHost: s\r\n{cookie}\r\n");
        assert_eq!(ask(&mut kept, request.as_bytes()).await.unwrap().0, 200);
        let request =
            format!("GET /ws HTTP/1.1\r\nHost: s\r\n{cookie}Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
        assert_eq!(ask(&mut socket, request.as_bytes()).await, Some((101, String::new())));
        // (Another host's change leaves them be.)
        let mut hosts = there.hosts.lock().unwrap().clone();
        hosts.insert("other.example.org".into(), routed(web.at, Vec::new(), &[]));
        there.publish(hosts.clone());
        socket.write_all(b"ping").await.unwrap();
        socket.read_exact(&mut [0; 4]).await.unwrap();
        hosts.remove("shop.example.org");
        there.publish(hosts);
        for client in [&mut kept, &mut socket] {
            let ended = tokio::time::timeout(Duration::from_secs(10), client.read(&mut [0; 16])).await;
            assert!(ended.expect("the connection ends").map_or(true, |read| read == 0));
        }
    }

    /// One fixed name shared again: the share that has ended gives the name to the newer one, whose link
    /// opens it, and has it back only to say that it ended.
    #[test]
    fn a_host_is_shared_again_once_its_first_share_has_ended() {
        let mut store = Store::default();
        let share = |name: &str, key: &str, until: u64| {
            json!({ "apiVersion": "kith.dev/v1", "kind": "Service", "metadata": { "name": name, "namespace": "default" },
                    "spec": { "selector": { "app": "web" }, "ports": [{ "port": 80 }],
                              "expose": { "host": "demo.example.org", "via": "edge",
                                          "link": { "key": key.repeat(64), "until": until } } } })
        };
        for (entry, resource) in [share("first", "a", 100), share("second", "b", 900)]
            .into_iter()
            .enumerate()
        {
            store.entry(entry as u64 + 1);
            store
                .apply_all(vec![serde_json::from_value(resource).unwrap()])
                .unwrap();
        }
        let prefix = kith_mesh::prefix(b"ca");
        for (view, at, has, refused) in [
            (false, 99, "Service/default/first", "Service/default/second"),
            (false, 100, "Service/default/second", "Service/default/first"),
            // (Both ended: the newer has it to say so, or the older; either way the host says it.)
            (false, 900, "Service/default/first", "Service/default/second"),
        ] {
            let (hosts, not) = exposed_in(&store, prefix, view, at);
            assert_eq!(hosts["demo.example.org"].service, has, "at {at}");
            assert!(not.contains_key(refused) && not.len() == 1, "at {at}: {not:?}");
        }
        // And as this node serves it: the link of the second, not a page that says it ended.
        let web = Web::default();
        look_at(&store, prefix, &web, false, 100);
        assert_eq!(
            web.hosts.lock().unwrap()["demo.example.org"]
                .link
                .as_ref()
                .unwrap()
                .until,
            900
        );
    }

    #[tokio::test]
    async fn requests_go_by_their_path_with_the_headers_kith_sets() {
        let (api, web) = (backend("api").await, backend("web").await);
        let routes = vec![prefix("/api", api.at), prefix("/web", web.at)];
        let (mut connect, _web) = shop(routed(web.at, routes, &[("x-env", "prod")])).await;
        let mut client = connect().await;
        // What a client says of where it is from, and the headers kith sets, are replaced;
        // one its Connection header names goes no further.
        let request = b"GET /api/items?to=/web HTTP/1.1\r\nHost: shop.example.org\r\nX-Forwarded-For: 192.0.2.66\r\n\
                        X-Forwarded-Host: other.example\r\nX-Forwarded-Proto: http\r\nX-Env: mine\r\n\
                        X-Real-IP: 192.0.2.66\r\nX_Forwarded_For: 192.0.2.66\r\n\
                        Connection: keep-alive, X-Secret\r\nX-Secret: s\r\n\r\n";
        let said = "api /api/items?to=/web 127.0.0.1 https shop.example.org shop.example.org prod - - - body=0";
        assert_eq!(ask(&mut client, request).await, Some((200, said.into())));
        // The next request on the connection goes by its own path, and so on.
        let said = "web /web/ 127.0.0.1 https shop.example.org shop.example.org prod - - - body=0";
        let request = b"GET /web/ HTTP/1.1\r\nHost: other.example\r\n\r\n";
        assert_eq!(ask(&mut client, request).await, Some((200, said.into())));
        for _ in 0..2 {
            let answer = ask(
                &mut client,
                b"GET /api/%2e%2e/web HTTP/1.1\r\nHost: shop.example.org\r\n\r\n",
            )
            .await;
            assert!(answer.unwrap().1.starts_with("api /api/%2e%2e/web "));
        }
        // (A connection on to a Service is kept while requests go to it.)
        assert_eq!(api.connections.load(std::sync::atomic::Ordering::SeqCst), 2);
        for path in ["/application", "//api", "/%2fapi", "/", "*"] {
            let request = format!("GET {path} HTTP/1.1\r\nHost: shop.example.org\r\n\r\n");
            assert_eq!(
                ask(&mut client, request.as_bytes()).await,
                Some((404, String::new())),
                "{path}"
            );
        }
        // A body goes on as it comes, one larger than any buffer of kith's included.
        let body = vec![b'x'; 3 << 20];
        let request = [
            format!(
                "POST /web/up HTTP/1.1\r\nHost: s\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
            &body,
        ]
        .concat();
        let (status, said) = ask(&mut client, &request).await.unwrap();
        assert!(status == 200 && said.ends_with(&format!(" body={}", 3 << 20)), "{said}");
        let request =
            b"POST /web/up HTTP/1.1\r\nHost: s\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert!(ask(&mut client, request).await.unwrap().1.ends_with(" body=5"));
        // A target in absolute form goes by its path, to the host kith serves.
        let request = b"GET http://other.example/api/x HTTP/1.1\r\nHost: other.example\r\n\r\n";
        let said = "api /api/x 127.0.0.1 https shop.example.org shop.example.org prod - - - body=0";
        assert_eq!(ask(&mut client, request).await, Some((200, said.into())));
    }

    #[tokio::test]
    async fn a_request_hyper_cannot_frame_one_way_reaches_no_service() {
        let api = backend("api").await;
        let (mut connect, _web) = shop(routed(api.at, vec![prefix("/api", api.at)], &[])).await;
        let many: String = (0..120).map(|n| format!("X-{n}: 1\r\n")).collect();
        // (hyper looks at the size between reads: a head a little over 64 KiB may pass.)
        let long = format!("X-Long: {}\r\n", "a".repeat(200_000));
        let refused = [
            (
                "folded",
                "GET /api/smuggled HTTP/1.1\r\nHost: s\r\nX-A: 1\r\n  folded\r\n\r\n".to_string(),
            ),
            (
                "two lengths",
                "POST /api/smuggled HTTP/1.1\r\nHost: s\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab".into(),
            ),
            (
                "NUL",
                "GET /api/smuggled HTTP/1.1\r\nHost: s\r\nX-A: a\0b\r\n\r\n".into(),
            ),
            (
                "not chunked",
                "POST /api/smuggled HTTP/1.1\r\nHost: s\r\nTransfer-Encoding: gzip\r\n\r\nab".into(),
            ),
            (
                "1.0 chunked",
                "POST /api/smuggled HTTP/1.0\r\nHost: s\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".into(),
            ),
            (
                "space before colon",
                "GET /api/smuggled HTTP/1.1\r\nHost: s\r\nContent-Length : 3\r\n\r\nabc".into(),
            ),
            (
                "too many",
                format!("GET /api/smuggled HTTP/1.1\r\nHost: s\r\n{many}\r\n"),
            ),
            (
                "too long",
                format!("GET /api/smuggled HTTP/1.1\r\nHost: s\r\n{long}\r\n"),
            ),
        ];
        for (what, request) in refused {
            let mut client = connect().await;
            let answer = ask(&mut client, request.as_bytes()).await;
            assert!(matches!(answer, None | Some((400 | 431, _))), "{what}: {answer:?}");
        }
        // Both a length and chunked: read as chunked (RFC 9112 6.3), and the connection
        // closed after, so what follows is never read as a request of its own.
        let mut client = connect().await;
        let request = b"POST /api/a HTTP/1.1\r\nHost: s\r\nContent-Length: 40\r\nTransfer-Encoding: chunked\r\n\r\n\
                        0\r\n\r\nGET /api/smuggled HTTP/1.1\r\nHost: s\r\n\r\n";
        let answer = ask(&mut client, request).await.unwrap();
        assert!(answer.0 == 200 && answer.1.starts_with("api /api/a ") && answer.1.ends_with(" body=0"));
        assert_eq!(ask(&mut client, b"GET /api/b HTTP/1.1\r\nHost: s\r\n\r\n").await, None);
        // A bare line feed: refused, or the request goes on as kith writes it.
        let mut client = connect().await;
        let answer = ask(&mut client, b"GET /api/lf HTTP/1.1\nHost: s\n\n").await;
        assert!(matches!(answer, None | Some((200 | 400, _))), "{answer:?}");

        let seen = String::from_utf8(api.seen.lock().unwrap().clone()).unwrap();
        assert!(!seen.contains("smuggled") && !seen.contains("folded"), "{seen}");
        assert!(!seen.replace("\r\n", "").contains('\n'), "{seen}");
    }

    #[test]
    fn a_client_does_not_say_where_it_is_from() {
        for name in [
            "x-forwarded-for",
            "x-forwarded-port",
            "x-forwarded-server",
            "x-forwarded-prefix",
            "forwarded",
            "x-real-ip",
            "x-client-ip",
            "x-original-url",
            "x-rewrite-url",
            "x_forwarded_for",
            "x_real_ip",
            "any_header",
        ] {
            assert!(forged(name), "{name}");
        }
        for name in ["x-env", "forwarded-for-fun", "cookie", "x-request-id", "authorization"] {
            assert!(!forged(name), "{name}");
        }
    }

    #[tokio::test]
    async fn an_upgrade_carries_bytes_after_the_101() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let api = backend("api").await;
        let limits = Limits::new(100, 100);
        let (mut connect, _web) = shop_with(routed(api.at, vec![prefix("/ws", api.at)], &[]), limits.clone()).await;
        let mut client = connect().await;
        // Only a WebSocket is switched to: a backend asked for h2c would then be sent requests
        // kith does not read. The request goes on as one with no upgrade in it.
        let request = b"GET /ws HTTP/1.1\r\nHost: s\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
                        HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n";
        let (status, said) = ask(&mut client, request).await.unwrap();
        assert!(status == 200 && said.starts_with("api /ws "), "{status} {said}");
        let request = b"GET /ws HTTP/1.1\r\nHost: s\r\nConnection: Upgrade\r\nUpgrade: WebSocket\r\n\r\n";
        assert_eq!(ask(&mut client, request).await, Some((101, String::new())));
        client.write_all(b"ping").await.unwrap();
        let mut four = [0; 4];
        tokio::time::timeout(Duration::from_secs(10), client.read_exact(&mut four))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&four, b"ping");
        // The connection holds its place under the limits while it carries bytes, and gives
        // it back once it ends: one upgraded is no way past them.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(limits.room.available_permits(), 99);
        drop(client);
        let mut waited = 0;
        while limits.room.available_permits() != 100 && waited < 100 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            waited += 1;
        }
        assert_eq!(limits.room.available_permits(), 100);
    }

    #[tokio::test]
    async fn a_host_without_paths_or_headers_carries_bytes_as_they_are() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut connect, _web) = shop(routed(listener.local_addr().unwrap(), Vec::new(), &[])).await;
        let mut client = connect().await;
        client.write_all(b"GET /x HTTP/1.1\nX: a\0b\n\n").await.unwrap();
        client.shutdown().await.unwrap();
        let (mut service, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        service.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"GET /x HTTP/1.1\nX: a\0b\n\n");
    }

    /// A client of port 443 is TLS, bytes to be decrypted: they never go by splice, only by the copy.
    #[tokio::test]
    async fn a_tls_client_never_reaches_splice() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut connect, _web) = shop(routed(listener.local_addr().unwrap(), Vec::new(), &[])).await;
        let mut client = connect().await;
        client.write_all(b"question").await.unwrap();
        let (mut service, _) = listener.accept().await.unwrap();
        let mut got = [0; 8];
        service.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"question");
        service.write_all(b"answer").await.unwrap();
        let mut got = [0; 6];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"answer");
        // (The server of 443 runs on this thread, which counts what splice moved.)
        assert_eq!(crate::services::splices(), 0);
    }

    /// The leading control node orders the certificate of a host only a worker serves, from
    /// an authority on 127.0.0.1; the worker's view has the certificate and the thumbprint
    /// (and no account key), it answers the challenge from them and serves the certificate
    /// once its view has it; and the worker, given `--acme`, asks the authority nothing and
    /// writes nothing.
    #[tokio::test]
    async fn orders_for_a_worker_that_serves_ingress_from_the_control_node() {
        use crate::cluster::{Cluster, pinned_peer};
        let host = "shop.example.org";
        let ca = crate::pki::Ca::create().unwrap();
        let edge = pinned_peer::node(&ca, "edge");
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("orders-for-a-worker", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        let leads = shared.raft.wait(Some(Duration::from_secs(30)));
        leads.current_leader(id, "leads").await.unwrap();
        let source = format!(
            "\
apiVersion: kith.dev/v1
kind: Node
metadata: {{ name: edge }}
spec: {{ trust: worker, ingress: true }}
---
apiVersion: kith.dev/v1
kind: Service
metadata: {{ name: web, namespace: shop }}
spec: {{ selector: {{ app: web }}, ports: [{{ port: 80 }}], expose: {{ host: {host}, via: edge }} }}
"
        );
        let resources = Resource::from_source(&source).unwrap().into_iter().map(Result::unwrap);
        let command = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(command).await.unwrap();
        let say_of_edge = |field: &str, said: Value| {
            let fields = serde_json::Map::from_iter([(field.to_string(), said)]);
            kith_store::Command::Patch {
                statuses: vec![("Node/edge".to_string(), fields)],
            }
        };
        shared
            .submit(say_of_edge("serves", json!({ "ingress": true })))
            .await
            .unwrap();
        // (It runs from a view, as the control node that let it join wrote.)
        shared.submit(say_of_edge("view", true.into())).await.unwrap();

        let (base, asked) = crate::acme::tests::authority(host, |_, answer| answer.clone()).await;
        let directory = format!("{base}/directory");
        let (stop, stopping) = watch::channel(false);
        let ordering = tokio::spawn(run(shared.clone(), Some(directory.clone()), None, stopping));
        let key = format!("Secret/shop/tls-{host}");
        // (What a control node sends the worker first: its whole view.)
        let view_of = |shared: &Shared| {
            let state = shared.store.lock().unwrap();
            let Some(crate::view::Sent::Whole { resources, .. }) = crate::view::round(&state, "edge", &mut None) else {
                panic!("a first round sends the whole view");
            };
            let mut view = Store::default();
            resources.into_iter().for_each(|resource| view.put(resource));
            view
        };
        // (Before the certificate: the worker's view, which has the host and no certificate.)
        let before = view_of(&shared);
        let deadline = Instant::now() + Duration::from_secs(60);
        // (When the thumbprint was written, and when the worker said its view holds it.)
        let (mut printed, mut reported) = (None, None);
        while shared.store.lock().unwrap().store.get(&key).is_none() {
            assert!(
                Instant::now() < deadline,
                "no certificate was ordered: {:?}",
                asked.lock().unwrap()
            );
            let print = thumbprint_of(&shared.store.lock().unwrap().store);
            let now = Instant::now();
            if print.is_some() {
                printed.get_or_insert(now);
            }
            // The worker's view is a while behind (longer than any fixed pause): until it says
            // it holds the thumbprint, the authority is asked nothing, as the worker would
            // answer its challenge 404 and the order fail.
            if reported.is_none() {
                assert!(
                    asked.lock().unwrap().is_empty(),
                    "the authority was asked before the worker had the thumbprint"
                );
            }
            if let Some(print) =
                print.filter(|_| reported.is_none() && printed.is_some_and(|at| now >= at + Duration::from_secs(7)))
            {
                shared.submit(say_of_edge("thumbprint", print.into())).await.unwrap();
                reported = Some(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            reported.is_some(),
            "a certificate was ordered before the worker said it had the thumbprint"
        );
        let _ = stop.send(true);
        ordering.await.unwrap();
        let status = shared
            .store
            .lock()
            .unwrap()
            .store
            .get("Service/shop/web")
            .unwrap()
            .status
            .clone();
        assert_eq!(status.unwrap()["tls"]["source"], "acme");

        // The worker's view: the certificate and the thumbprint, never the account key.
        let view = view_of(&shared);
        assert!(view.get(&key).is_some());
        assert!(view.get(ACCOUNT).is_none());
        let account = look(
            &shared.store.lock().unwrap().store,
            kith_mesh::prefix(b"ca"),
            &Web::default(),
            false,
        )
        .1;
        let thumbprint = account.unwrap().thumbprint();
        assert_eq!(thumbprint_of(&view).as_deref(), Some(thumbprint.as_str()));

        // It answers the authority's challenge with the thumbprint its view holds, and serves
        // the certificate from the next look at its view: nothing is started again.
        let web = Arc::new(Web::default());
        let prefix = kith_mesh::prefix(b"ca");
        let (wanting, account, naming) = look(&before, prefix, &web, true);
        assert_eq!((wanting.len(), account.is_none(), naming.len()), (1, true, 0));
        assert!(web.certificates.0.lock().unwrap().is_empty());
        let (wanting, account, _) = look(&view, prefix, &web, true);
        assert!(wanting.is_empty() && account.is_none());
        assert!(web.certificates.0.lock().unwrap().contains_key(host));
        let uri: Uri = "/.well-known/acme-challenge/a-token_1".parse().unwrap();
        let said = plain(State(web.clone()), HeaderMap::new(), uri).await;
        assert_eq!(said.status(), StatusCode::OK);
        let said = axum::body::to_bytes(said.into_body(), 4096).await.unwrap();
        assert_eq!(said, acme::answer("a-token_1", &thumbprint).as_bytes());

        // The worker, running from that view with --acme, asks the authority nothing: its
        // certificates are the control node's to order, and it has no account to order with.
        let worker = pinned_peer::shared_with("orders-for-a-worker-edge", edge, &[]).await;
        let mut held = view_of(&shared);
        held.remove(&key);
        worker.store.lock().unwrap().store = held.clone();
        worker.view.send_replace(Some(u64::MAX));
        let were = asked.lock().unwrap().len();
        let (stop, stopping) = watch::channel(false);
        let running = tokio::spawn(run(worker.clone(), Some(directory), None, stopping));
        tokio::time::sleep(Duration::from_secs(3)).await;
        let _ = stop.send(true);
        running.await.unwrap();
        assert_eq!(asked.lock().unwrap().len(), were, "the worker asked the authority");
        assert!(
            worker.store.lock().unwrap().store == held,
            "the worker wrote to its view"
        );
    }

    /// Orders wait on each reachable worker that serves ingress from a view until it says its
    /// view holds the thumbprint; a worker says it when its own Node does not.
    #[test]
    fn the_leader_orders_once_each_ingress_worker_holds_the_thumbprint() {
        let mut store = Store::default();
        let node = |name: &str| {
            format!("apiVersion: kith.dev/v1\nkind: Node\nmetadata: {{ name: {name} }}\nspec: {{}}\n---\n")
        };
        let source: String = ["a", "b", "c", "d", "e"].map(node).concat();
        for resource in Resource::from_source(&source).unwrap() {
            store.put(resource.unwrap());
        }
        let set = |store: &mut Store, name: &str, status: Value| {
            store.set_status(&format!("Node/{name}"), Some(status)).unwrap()
        };
        // a: a control node that serves ingress (it has the account); b: a viewed worker that
        // does not serve ingress; c and d: viewed ingress workers, d unreachable; e: one that
        // says it already.
        set(&mut store, "a", json!({ "serves": { "ingress": true } }));
        set(&mut store, "b", json!({ "view": true, "serves": { "dns": 53 } }));
        set(&mut store, "c", json!({ "view": true, "serves": { "ingress": true } }));
        set(
            &mut store,
            "d",
            json!({ "view": true, "serves": { "ingress": true }, "state": "unreachable" }),
        );
        set(
            &mut store,
            "e",
            json!({ "view": true, "serves": { "ingress": true }, "thumbprint": "print" }),
        );
        assert_eq!(unanswered(&store, "print"), ["c"]);
        assert_eq!(unanswered(&store, "another"), ["c", "e"]);

        assert_eq!(to_say(&store, "c", Some("print")).as_deref(), Some("print"));
        assert_eq!(to_say(&store, "e", Some("print")), None);
        assert_eq!(to_say(&store, "e", Some("another")).as_deref(), Some("another"));
        assert_eq!(to_say(&store, "c", None), None);
        assert_eq!(to_say(&store, "gone", Some("print")), None);
        set(
            &mut store,
            "c",
            json!({ "view": true, "serves": { "ingress": true }, "thumbprint": "print" }),
        );
        assert!(unanswered(&store, "print").is_empty());
    }

    /// On the node that holds the CA, `keep_lan` keeps the LAN root (in `LAN_CA`, the one a client
    /// is given) and makes a certificate for each LAN host, once: a second pass makes nothing again.
    #[tokio::test]
    async fn keep_lan_keeps_the_lan_root_and_makes_a_certificate_for_each_lan_host() {
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("keep-lan", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let source = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: web, namespace: shop }\n\
                      spec: { selector: { app: web }, ports: [{ port: 80 }], lan: {} }\n---\n";
        let resources = Resource::from_source(source).unwrap().into_iter().map(Result::unwrap);
        let apply = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(apply).await.unwrap();

        let prefix = kith_mesh::prefix(b"ca");
        let held = shared.cluster.as_ref().unwrap().ca.as_ref().unwrap();
        let mut tried = BTreeMap::new();
        keep_lan(&shared, held, prefix, &mut tried).await;
        let root = held.lan_root().unwrap();
        let (kept, made) = {
            let state = shared.store.lock().unwrap();
            (
                state.store.get(LAN_CA).unwrap().spec["data"].clone(),
                secret(&state.store, "Secret/shop/tls-web.kith.local"),
            )
        };
        assert_eq!(kept["ca.crt"], root.cert);
        assert_ne!(root.cert, held.cert);
        assert!(crate::pki::certified(&made["tls.crt"], &made["tls.key"], "web.kith.local").is_ok());
        assert!(fresh(&made["tls.crt"], &made["tls.key"], "web.kith.local", now()));

        keep_lan(&shared, held, prefix, &mut tried).await;
        let again = {
            let state = shared.store.lock().unwrap();
            secret(&state.store, "Secret/shop/tls-web.kith.local")
        };
        assert_eq!(again, made);

        // A root other than the one held (as after its files were removed and made again) is kept
        // in its place, and the leaf made under the old one is made again, though it is fresh.
        put(&shared, LAN_CA, json!({ "ca.crt": "an older LAN root" }))
            .await
            .unwrap();
        tried.clear();
        keep_lan(&shared, held, prefix, &mut tried).await;
        let remade = {
            let state = shared.store.lock().unwrap();
            secret(&state.store, "Secret/shop/tls-web.kith.local")
        };
        assert_ne!(remade, made);
        assert!(crate::pki::certified(&remade["tls.crt"], &remade["tls.key"], "web.kith.local").is_ok());

        // A certificate fresh by its time but made under another root (the held root is the same)
        // is made again under the held one: fresh is not enough, it must verify under the root kept.
        let (other, other_key) = crate::pki::lan::Lan::create().unwrap().issue("web").unwrap();
        put(
            &shared,
            "Secret/shop/tls-web.kith.local",
            json!({ "tls.crt": other, "tls.key": other_key }),
        )
        .await
        .unwrap();
        put(&shared, LAN_CA, json!({ "ca.crt": root.cert })).await.unwrap();
        tried.clear();
        keep_lan(&shared, held, prefix, &mut tried).await;
        let under = {
            let state = shared.store.lock().unwrap();
            secret(&state.store, "Secret/shop/tls-web.kith.local")
        };
        assert_ne!(under["tls.crt"], other);
        assert!(crate::pki::lan::verified_under(
            &root.cert,
            &under["tls.crt"],
            "web.kith.local"
        ));
    }

    /// On the node that holds the CA and serves no ingress, `keep_lan_only` is the loop that makes
    /// the LAN name's certificate: a Service with a LAN name applied and the store's generation
    /// moved on makes it, well before the loop's minute is up.
    #[tokio::test]
    async fn keep_lan_only_makes_a_lan_leaf_when_the_store_changes() {
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("keep-lan-only", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let (stop, stopping) = watch::channel(false);
        let looping = tokio::spawn(keep_lan_only(shared.clone(), stopping));
        // (The loop has run once, with nothing to make, and waits for the store to change.)
        tokio::task::yield_now().await;
        let source = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: web, namespace: shop }\n\
                      spec: { selector: { app: web }, ports: [{ port: 80 }], lan: {} }\n---\n";
        let resources = Resource::from_source(source).unwrap().into_iter().map(Result::unwrap);
        let apply = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(apply).await.unwrap();
        shared.generation.send_modify(|g| *g += 1);

        let made = async {
            loop {
                let leaf = {
                    let state = shared.store.lock().unwrap();
                    secret(&state.store, "Secret/shop/tls-web.kith.local")
                };
                if leaf.contains_key("tls.crt") {
                    return leaf;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let made = tokio::time::timeout(Duration::from_secs(20), made)
            .await
            .expect("a LAN leaf is made after the store changes");
        assert!(crate::pki::certified(&made["tls.crt"], &made["tls.key"], "web.kith.local").is_ok());
        stop.send(true).unwrap();
        looping.await.unwrap();
    }

    /// A CA whose LAN root is half there (a key, no certificate) is said once to have no LAN CA,
    /// and makes nothing: each pass after the first asks for the root again and says nothing.
    #[tokio::test]
    async fn keep_lan_says_a_root_it_cannot_read_once() {
        use crate::cluster::{Cluster, pinned_peer};
        let dir = crate::scratch::Scratch::new("kithd-keep-lan-no-ca");
        std::fs::write(dir.join("lan.key"), "not a key").unwrap();
        let ca = crate::pki::Ca::create().unwrap().keep_in(&dir);
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("keep-lan-no-ca", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let source = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: web, namespace: shop }\n\
                      spec: { selector: { app: web }, ports: [{ port: 80 }], lan: {} }\n---\n";
        let resources = Resource::from_source(source).unwrap().into_iter().map(Result::unwrap);
        let apply = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(apply).await.unwrap();

        let prefix = kith_mesh::prefix(b"ca");
        let held = shared.cluster.as_ref().unwrap().ca.as_ref().unwrap();
        let mut tried = BTreeMap::new();
        keep_lan(&shared, held, prefix, &mut tried).await;
        let said = tried.get(NO_LAN_CA).copied();
        assert!(said.is_some());
        keep_lan(&shared, held, prefix, &mut tried).await;
        assert_eq!(tried.get(NO_LAN_CA).copied(), said);
        let made = {
            let state = shared.store.lock().unwrap();
            secret(&state.store, "Secret/shop/tls-web.kith.local")
        };
        assert!(made.is_empty());
    }

    /// A host that says `issuer: cluster` gets its certificate from the cluster CA, by the node
    /// that holds it, with no authority asked: the Secret, a status that says where it came from,
    /// and a new one made once the old is in its last third, before it ends. A host that does not
    /// say it is left to ACME; one just made is not made again at once.
    #[tokio::test]
    async fn ingress_cluster_issuer_host_is_issued_and_renewed_before_it_ends() {
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("cluster-issuer", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let service = |name: &str, expose: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name}, namespace: shop }}\n\
                 spec: {{ selector: {{ app: {name} }}, ports: [{{ port: 80 }}], expose: {expose} }}\n---\n"
            )
        };
        let source = service("nas", "{ host: nas.home.lan, via: edge, issuer: cluster }")
            + &service("web", "{ host: web.example.org, via: edge }");
        let resources = Resource::from_source(&source).unwrap().into_iter().map(Result::unwrap);
        let apply = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(apply).await.unwrap();

        let prefix = kith_mesh::prefix(b"ca");
        let wanting = |at: u64| {
            let state = shared.store.lock().unwrap();
            let (wanting, _, _) = look_at(&state.store, prefix, &Web::default(), false, at);
            wanting
                .into_iter()
                .map(|(host, of)| (host, of.cluster))
                .collect::<Vec<_>>()
        };
        let secret_of = |host: &str| {
            let state = shared.store.lock().unwrap();
            secret(&state.store, &format!("Secret/shop/tls-{host}"))
        };
        let t0 = now();
        let both = [
            ("nas.home.lan".to_string(), true),
            ("web.example.org".to_string(), false),
        ];
        assert_eq!(wanting(t0), both);

        let held = shared.cluster.as_ref().unwrap().ca.as_ref().unwrap();
        let life = Duration::from_secs(600);
        let (host, of) = {
            let state = shared.store.lock().unwrap();
            let (hosts, _) = exposed(&state.store, prefix);
            ("nas.home.lan".to_string(), hosts["nas.home.lan"].clone())
        };
        let mut retry = BTreeMap::new();
        issue_cluster(&shared, held, &host, &of, life, t0, &mut retry).await;
        let first = secret_of(&host);
        let until = |held: &BTreeMap<String, String>| {
            let chain = crate::pki::certified(&held["tls.crt"], &held["tls.key"], "nas.home.lan").unwrap();
            validity(chain.cert.first().unwrap()).unwrap().1
        };
        assert_eq!(until(&first), t0 + 600);
        // The CA signed it: trusted by it, for this name.
        let status = {
            let state = shared.store.lock().unwrap();
            state
                .store
                .get(&of.service)
                .and_then(|service| service.status.clone())
                .unwrap()
        };
        assert_eq!(status["tls"]["state"], "ready");
        assert_eq!(status["tls"]["source"], "cluster");
        assert_eq!(status["tls"]["secret"], "Secret/shop/tls-nas.home.lan");
        // The other host is for ACME: nothing of its own was made, and it is still wanted.
        assert!(secret_of("web.example.org").is_empty());
        assert_eq!(wanting(t0 + 1), [("web.example.org".to_string(), false)]);
        // Held at once again: not made twice.
        issue_cluster(&shared, held, &host, &of, life, t0 + 1, &mut retry).await;
        assert_eq!(secret_of(&host), first);

        // In the last third of its time (a minute back and 600 s on: 220 s) it is wanted, and the
        // next is made before this one ends.
        assert_eq!(wanting(t0 + 300), [("web.example.org".to_string(), false)]);
        let late = t0 + 450;
        assert!(late < until(&first));
        assert_eq!(wanting(late), both);
        issue_cluster(&shared, held, &host, &of, life, late, &mut BTreeMap::new()).await;
        let renewed = secret_of(&host);
        assert_ne!(renewed["tls.crt"], first["tls.crt"]);
        assert_eq!(until(&renewed), late + 600);
        assert_eq!(wanting(late), [("web.example.org".to_string(), false)]);
    }

    /// The LAN CA refuses a host outside the cluster's LAN domains: the error is said once (a
    /// second round, an hour on, with the same error makes no write to the store), and a
    /// different error is said.
    #[tokio::test]
    async fn ingress_cluster_issuer_refusal_is_said_once_and_waits_an_hour() {
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("cluster-issuer-refused", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let source = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: nas, namespace: shop }\n\
                      spec: { selector: { app: nas }, ports: [{ port: 80 }], expose: { host: nas.home.lan, via: edge, issuer: cluster } }\n";
        let resources = Resource::from_source(source).unwrap().into_iter().map(Result::unwrap);
        let apply = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(apply).await.unwrap();
        let of = {
            let state = shared.store.lock().unwrap();
            let (hosts, _) = exposed(&state.store, kith_mesh::prefix(b"ca"));
            hosts["nas.home.lan"].clone()
        };
        let held = shared.cluster.as_ref().unwrap().ca.as_ref().unwrap();
        let life = Duration::from_secs(600);
        let applied = || format!("{:?}", shared.raft.metrics().borrow().last_applied);
        let tls = || {
            let state = shared.store.lock().unwrap();
            let status = state.store.get(&of.service).and_then(|s| s.status.clone());
            status.unwrap()["tls"].clone()
        };
        let t0 = now();
        // (Not a LAN name: the signer refuses it, however it came to be asked.)
        issue_cluster(&shared, held, "nas.example.com", &of, life, t0, &mut BTreeMap::new()).await;
        let first = tls();
        assert_eq!(first["state"], "error");
        assert!(first["message"].as_str().unwrap().contains("LAN domains"), "{first}");
        assert_eq!(first["at"], t0);
        let written = applied();
        // An hour on, by a node that remembers nothing (a restart, a new leader): the same
        // error, and nothing written. (A minute on, it waits: no attempt at all.)
        issue_cluster(
            &shared,
            held,
            "nas.example.com",
            &of,
            life,
            t0 + 60,
            &mut BTreeMap::new(),
        )
        .await;
        issue_cluster(
            &shared,
            held,
            "nas.example.com",
            &of,
            life,
            t0 + 3_601,
            &mut BTreeMap::new(),
        )
        .await;
        assert_eq!(applied(), written);
        assert_eq!(tls(), first);
        // Another error is news.
        issue_cluster(
            &shared,
            held,
            "nas.example.net",
            &of,
            life,
            t0 + 7_300,
            &mut BTreeMap::new(),
        )
        .await;
        assert_ne!(applied(), written);
        assert_eq!(tls()["at"], t0 + 7_300);
    }

    /// `issuer: cluster` is refused for a host outside the Cluster's `lanDomains` (the defaults
    /// where it names none), under cluster.local or kith, and for one its Namespace does not keep.
    #[test]
    fn a_host_the_lan_ca_would_refuse_is_not_exposed() {
        let store = std::cell::RefCell::new(Store::default());
        let apply = |source: String| {
            let resource = Resource::from_source(&source).unwrap().remove(0);
            resource
                .map_err(|e| e.msg)
                .and_then(|resource| store.borrow_mut().apply(resource).map_err(|e| e.to_string()))
        };
        let service = |namespace: &str, name: &str, host: &str, issuer: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name}, namespace: {namespace} }}\nspec:\n  \
                 selector: {{ app: {name} }}\n  ports: [{{ port: 80 }}]\n  expose: {{ host: {host}, via: edge, issuer: {issuer} }}\n"
            )
        };
        apply(service("a", "ok", "nas.home.arpa", "cluster")).unwrap();
        apply(service("a", "public", "shop.example.org", "cluster")).unwrap();
        apply(service("a", "acme", "shop.example.net", "acme")).unwrap();
        // Refused when applied: no LAN name there can be.
        for host in ["nas", "x.cluster.local", "cluster.local", "x.kith"] {
            let said = apply(service("a", "bad", host, "cluster")).unwrap_err();
            assert!(said.contains("expose.issuer"), "{host}: {said}");
        }
        apply(
            "apiVersion: kith.dev/v1\nkind: Namespace\nmetadata: { name: b }\nspec: { hosts: ['*.home.arpa'] }\n"
                .into(),
        )
        .unwrap();
        apply(service("b", "kept", "nas.home.lan", "cluster")).unwrap();
        apply(service("b", "within", "tv.home.arpa", "cluster")).unwrap();
        let prefix = kith_mesh::prefix(b"ca");
        let (hosts, refused) = exposed(&store.borrow(), prefix);
        assert_eq!(hosts.keys().collect::<Vec<_>>(), ["shop.example.net", "tv.home.arpa"]);
        assert!(refused["Service/a/public"].contains("LAN domains"), "{refused:?}");
        assert!(refused["Service/b/kept"].contains("exposes only"), "{refused:?}");
        // (The Namespace b keeps *.home.arpa, so a's nas.home.arpa is b's now.)
        assert!(
            refused["Service/a/ok"].contains("kept for the namespace b"),
            "{refused:?}"
        );
        assert_eq!(refused.len(), 3);

        // The cluster's own list replaces the defaults.
        apply(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: { name: main }\nspec: { lanDomains: [corp.example] }\n"
                .into(),
        )
        .unwrap();
        let (hosts, refused) = exposed(&store.borrow(), prefix);
        assert_eq!(hosts.keys().collect::<Vec<_>>(), ["shop.example.net"]);
        assert!(refused["Service/a/ok"].contains("LAN domains"), "{refused:?}");
    }

    /// A leaf names the LAN CA as its issuer only where the LAN CA signed it: a node's certificate or an
    /// authority's is not that CA's (the check of a host moved to `issuer: acme`, audit).
    #[test]
    fn a_leaf_names_the_lan_ca_as_its_issuer_only_where_the_lan_ca_signed_it() {
        let ca = crate::pki::Ca::create().unwrap();
        let lan = ca.lan(&["home.lan".to_string()]).unwrap();
        let (chain, key) = lan.issue_host("nas.home.lan", now(), Duration::from_secs(600)).unwrap();
        let signed = crate::pki::certified(&chain, &key, "nas.home.lan").unwrap();
        assert!(lan_issued(signed.cert[0].as_ref()), "the LAN CA's own leaf");
        let (node, node_key) = ca.issue("edge").unwrap();
        let by_cluster = crate::pki::certified(&node, &node_key, "edge.node.kith").unwrap();
        assert!(!lan_issued(by_cluster.cert[0].as_ref()), "the cluster CA's leaf");
        assert!(!lan_issued(&[]), "nothing");
    }

    /// The near-end warning of the LAN root is said once a day, not at every pass (T-1351).
    #[test]
    fn a_near_end_warning_is_said_once_a_day() {
        let mut tried = BTreeMap::new();
        assert!(warn_due(&mut tried, NEAR_END_WARNING, 1000));
        assert!(!warn_due(&mut tried, NEAR_END_WARNING, 1000 + 60));
        assert!(!warn_due(&mut tried, NEAR_END_WARNING, 1000 + 86_399));
        assert!(warn_due(&mut tried, NEAR_END_WARNING, 1000 + 86_400));
    }

    /// The thumbprint map a control node writes is the ConfigMap of [`THUMBPRINT`] holding the account's
    /// thumbprint and nothing else.
    #[test]
    fn the_thumbprint_map_holds_the_thumbprint_alone() {
        let map = thumbprint_map("abc").unwrap();
        assert_eq!(map.key(), format!("ConfigMap/{THUMBPRINT}"));
        assert_eq!(map.spec["data"], json!({ "thumbprint": "abc" }));
    }

    /// A host its owner moves from `issuer: cluster` to `issuer: acme` is wanted from the authority at
    /// once: the LAN CA's certificate the Secret still holds is not the authority's, however fresh
    /// (audit, `look_at`). Until the order succeeds the old certificate stays in use.
    #[test]
    fn a_host_moved_from_the_lan_ca_to_acme_is_wanted_while_its_certificate_is_the_lan_cas() {
        let ca = crate::pki::Ca::create().unwrap();
        let lan = ca.lan(&["home.lan".to_string()]).unwrap();
        let at = now();
        let life = Duration::from_secs(30 * 86_400);
        let (chain, key) = lan.issue_host("nas.home.lan", at, life).unwrap();
        let mut store = Store::default();
        let service = Resource::from_source(
            "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: nas, namespace: shop }\n\
             spec: { selector: { app: nas }, ports: [{ port: 80 }], expose: { host: nas.home.lan, via: edge, issuer: acme } }\n",
        )
        .unwrap()
        .remove(0)
        .unwrap();
        store.apply(service).unwrap();
        let held: Resource = serde_json::from_value(json!({
            "apiVersion": "kith.dev/v1", "kind": "Secret",
            "metadata": { "name": "tls-nas.home.lan", "namespace": "shop" },
            "spec": { "data": { "tls.crt": chain, "tls.key": key } },
        }))
        .unwrap();
        store.apply(held).unwrap();
        store
            .set_status(
                "Service/shop/nas",
                Some(json!({"tls": {
                    "state": "ready", "secret": "Secret/shop/tls-nas.home.lan", "source": "cluster", "at": now()
                }})),
            )
            .unwrap();
        let prefix = kith_mesh::prefix(b"ca");
        assert!(exposed(&store, prefix).0.contains_key("nas.home.lan"));
        let (wanting, _, _) = look_at(&store, prefix, &Web::default(), false, at);
        assert!(
            wanting.iter().any(|(host, _)| host.as_str() == "nas.home.lan"),
            "the LAN CA's certificate is not the ACME authority's: {:?}",
            wanting.iter().map(|(host, _)| host).collect::<Vec<_>>()
        );
    }

    /// A cluster-issued certificate whose Secret is deleted is made again at once: a host signed a
    /// minute ago is not held back by the hour's pause meant for failures (audit, `issue_cluster`).
    #[tokio::test]
    async fn a_cluster_certificate_whose_secret_is_deleted_is_made_again_at_once() {
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("cluster-remade", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let source = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: nas, namespace: shop }\n\
                      spec: { selector: { app: nas }, ports: [{ port: 80 }], expose: { host: nas.home.lan, via: edge, issuer: cluster } }\n";
        let resources = Resource::from_source(source).unwrap().into_iter().map(Result::unwrap);
        let apply = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(apply).await.unwrap();
        let prefix = kith_mesh::prefix(b"ca");
        let held = shared.cluster.as_ref().unwrap().ca.as_ref().unwrap();
        let (host, of) = {
            let state = shared.store.lock().unwrap();
            let (hosts, _) = exposed(&state.store, prefix);
            ("nas.home.lan".to_string(), hosts["nas.home.lan"].clone())
        };
        let key = format!("Secret/shop/tls-{host}");
        let held_now = |shared: &Shared| secret(&shared.store.lock().unwrap().store, &key);
        let t0 = now();
        let mut retry = BTreeMap::new();
        issue_cluster(&shared, held, &host, &of, Duration::from_secs(600), t0, &mut retry).await;
        assert!(held_now(&shared).contains_key("tls.crt"));
        shared
            .submit(kith_store::Command::Delete { key: key.clone() })
            .await
            .unwrap();
        assert!(!held_now(&shared).contains_key("tls.crt"));
        issue_cluster(&shared, held, &host, &of, Duration::from_secs(600), t0 + 60, &mut retry).await;
        assert!(held_now(&shared).contains_key("tls.crt"), "made again a minute on");
    }

    /// The LAN leaf of a name no exposed Service names any more is taken away by the CA holder, and a
    /// Secret under a LAN name that the LAN root does not vouch for (the owner's own) is kept (T-1706).
    #[tokio::test]
    async fn keep_lan_takes_away_the_leaf_of_a_lan_name_no_service_names() {
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("keep-lan-released", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let source = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: web, namespace: shop }\n\
                      spec: { selector: { app: web }, ports: [{ port: 80 }], lan: {} }\n---\n";
        let resources = Resource::from_source(source).unwrap().into_iter().map(Result::unwrap);
        let apply = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(apply).await.unwrap();
        let prefix = kith_mesh::prefix(b"ca");
        let held = shared.cluster.as_ref().unwrap().ca.as_ref().unwrap();
        let mut tried = BTreeMap::new();
        keep_lan(&shared, held, prefix, &mut tried).await;
        let leaf = "Secret/shop/tls-web.kith.local";
        let has = |shared: &Shared, key: &str| secret(&shared.store.lock().unwrap().store, key).contains_key("tls.crt");
        assert!(has(&shared, leaf));
        let owned: Resource = serde_json::from_value(json!({
            "apiVersion": "kith.dev/v1", "kind": "Secret",
            "metadata": { "name": "tls-manual.kith.local", "namespace": "shop" },
            "spec": { "data": { "tls.crt": "not a certificate", "tls.key": "not a key" } },
        }))
        .unwrap();
        let put = kith_store::Command::Apply {
            resources: vec![owned],
            at: now(),
        };
        shared.submit(put).await.unwrap();
        shared
            .submit(kith_store::Command::Delete {
                key: "Service/shop/web".into(),
            })
            .await
            .unwrap();
        keep_lan(&shared, held, prefix, &mut tried).await;
        assert!(!has(&shared, leaf), "the leaf of a name no Service names is taken away");
        assert!(
            shared
                .store
                .lock()
                .unwrap()
                .store
                .get("Secret/shop/tls-manual.kith.local")
                .is_some(),
            "a Secret the root does not vouch for is kept"
        );
    }

    /// An authority that never answers holds up one order batch, not the loop: a host whose good
    /// certificate is applied while another host's order hangs is named in its Service's status at once
    /// (audit, `run`: the orders used to be awaited inside the loop, for up to ten minutes a host).
    #[tokio::test]
    async fn a_hung_order_holds_up_no_other_host_in_the_loop() {
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("hung-order", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        // A node that serves ingress (it is not the one that runs the test: the leader orders for it).
        let edge = Resource::from_source("apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: edge }\nspec: {}\n")
            .unwrap()
            .remove(0)
            .unwrap();
        shared
            .submit(kith_store::Command::Apply {
                resources: vec![edge],
                at: now(),
            })
            .await
            .unwrap();
        let serves = kith_store::Command::Patch {
            statuses: vec![(
                "Node/edge".to_string(),
                serde_json::Map::from_iter([("serves".to_string(), json!({ "ingress": true }))]),
            )],
        };
        shared.submit(serves).await.unwrap();
        let service = |name: &str, host: &str| {
            format!(
                "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name}, namespace: shop }}\n\
                 spec: {{ selector: {{ app: {name} }}, ports: [{{ port: 80 }}], expose: {{ host: {host}, via: edge }} }}\n"
            )
        };
        let apply = service("slow", "a-slow.example.org") + "---\n" + &service("quick", "quick.example.org");
        let resources = Resource::from_source(&apply).unwrap().into_iter().map(Result::unwrap);
        let apply = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(apply).await.unwrap();
        // An authority that accepts and never answers.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let directory = format!("http://127.0.0.1:{}/directory", silent.local_addr().unwrap().port());
        let hold = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((socket, _)) = silent.accept().await {
                open.push(socket);
            }
        });
        let (stop, stopping) = watch::channel(false);
        let looping = tokio::spawn(run(shared.clone(), Some(directory), None, stopping));
        let tls_of = |service: &str| {
            let state = shared.store.lock().unwrap();
            state
                .store
                .get(&format!("Service/shop/{service}"))
                .and_then(|service| service.status.clone())
                .map(|status| status["tls"].clone())
                .unwrap_or_default()
        };
        // (Holds `done` within twenty seconds, or says `what`.)
        async fn settles(what: &str, done: impl Fn() -> bool) {
            let wait = async {
                while !done() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            if tokio::time::timeout(Duration::from_secs(20), wait).await.is_err() {
                panic!("{what}");
            }
        }
        settles("the order for slow is under way", || {
            tls_of("slow")["state"] == "ordering"
        })
        .await;
        // The order hangs; a certificate applied by hand for quick is named while it does.
        let mut params = rcgen::CertificateParams::new(vec!["quick.example.org".to_string()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2099, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let held: Resource = serde_json::from_value(json!({
            "apiVersion": "kith.dev/v1", "kind": "Secret",
            "metadata": { "name": "tls-quick.example.org", "namespace": "shop" },
            "spec": { "data": { "tls.crt": cert.pem(), "tls.key": key.serialize_pem() } },
        }))
        .unwrap();
        let put = kith_store::Command::Apply {
            resources: vec![held],
            at: now(),
        };
        shared.submit(put).await.unwrap();
        settles("quick's certificate is named while slow's order hangs", || {
            tls_of("quick")["secret"] == "Secret/shop/tls-quick.example.org"
        })
        .await;
        stop.send(true).unwrap();
        looping.await.unwrap();
        hold.abort();
    }

    /// A control node whose ingress cannot have ports 443 and 80 (another process holds them) still makes
    /// the certificate of a host `expose.issuer: cluster` names: the loop goes on without serving, where
    /// it used to return and make nothing (audit, `run`). Where this process cannot bind 443 at all, the
    /// bind fails the same way.
    #[tokio::test]
    async fn a_busy_port_leaves_the_cluster_certificates_to_be_made() {
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("busy-port-run", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let source = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: nas, namespace: shop }\n\
                      spec: { selector: { app: nas }, ports: [{ port: 80 }], expose: { host: nas.home.lan, via: edge, issuer: cluster } }\n";
        let resources = Resource::from_source(source).unwrap().into_iter().map(Result::unwrap);
        let apply = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(apply).await.unwrap();
        // Held by another process, where this one may hold it at all.
        let _busy = tokio::net::TcpListener::bind("[::]:443").await.ok();
        let (strays, _taken) = tokio::sync::mpsc::unbounded_channel();
        let (stop, stopping) = watch::channel(false);
        let ports = Arc::new(Ports::new(true));
        let looping = tokio::spawn(run(shared.clone(), None, Some((strays, ports.clone())), stopping));
        let key = "Secret/shop/tls-nas.home.lan";
        let made = async {
            loop {
                let held = secret(&shared.store.lock().unwrap().store, key);
                if held.contains_key("tls.crt") {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), made)
            .await
            .expect("the cluster certificate is made though the ports are busy");
        // (It says why it waits, and the ports are the proxy's meanwhile.)
        assert!(ports.waiting().borrow().is_some() && !*ports.ingress().borrow());
        stop.send(true).unwrap();
        looping.await.unwrap();
    }

    /// One Service of a leader that serves ingress through the worker `edge`, applied with `source`.
    async fn leader_with_services(tag: &str, source: &str) -> Arc<Shared> {
        // These tests call the order path without starting ingress::run.
        let _ = rustls::crypto::ring::default_provider().install_default();
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of(tag, control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let edge = "apiVersion: kith.dev/v1\nkind: Node\nmetadata: { name: edge }\nspec: {}\n";
        let edge = Resource::from_source(edge).unwrap().remove(0).unwrap();
        let apply = kith_store::Command::Apply {
            resources: vec![edge],
            at: now(),
        };
        shared.submit(apply).await.unwrap();
        let serves = kith_store::Command::Patch {
            statuses: vec![(
                "Node/edge".to_string(),
                serde_json::Map::from_iter([("serves".to_string(), json!({ "ingress": true }))]),
            )],
        };
        shared.submit(serves).await.unwrap();
        let resources = Resource::from_source(source).unwrap().into_iter().map(Result::unwrap);
        let apply = kith_store::Command::Apply {
            resources: resources.collect(),
            at: now(),
        };
        shared.submit(apply).await.unwrap();
        shared
    }

    #[tokio::test]
    async fn competing_orders_share_one_turn() {
        let host = "shop.example.org";
        let shared = leader_with_services("competing-orders", &exposed_service("web", host)).await;
        let service = "Service/shop/web";
        let at = now();
        let start = |by: &str| json!({"state": "ordering", "at": at, "by": by});
        let (a, b) = tokio::join!(say(&shared, service, start("a")), say(&shared, service, start("edge")));
        assert_ne!(a, b, "only one start should be committed");
        let leader = shared.raft.metrics().borrow().id;
        {
            let state = shared.store.lock().unwrap();
            assert!(order_busy(&state.store, service, leader, at + ORDER_LIMIT - 1));
            assert!(!order_busy(&state.store, service, leader, at + ORDER_LIMIT));
        }
        let done = json!({"state":"error", "at": at, "by": if a { "a" } else { "edge" }});
        assert!(
            say(&shared, service, done).await,
            "finishing never waits for the order limit"
        );
        assert!(
            !say(&shared, service, start("a")).await,
            "a late starter sees the previous attempt"
        );
    }

    #[tokio::test]
    async fn competing_orders_contact_the_authority_once() {
        let host = "shop.example.org";
        let shared = leader_with_services("competing-requests", &exposed_service("web", host)).await;
        let of = exposed_of(&shared, host);
        let refuser = refuser(false).await;
        let account = acme::Account::from_pkcs8(&acme::Account::generate().unwrap()).unwrap();
        let (mut first, mut second) = (BTreeMap::new(), BTreeMap::new());
        let (a, b) = tokio::join!(
            order(&shared, &refuser.base, &account, host, &of, &mut first, BETWEEN_ORDERS),
            order(&shared, &refuser.base, &account, host, &of, &mut second, BETWEEN_ORDERS)
        );
        assert_ne!(a, b);
        assert_eq!(refuser.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A Service `name` of namespace shop that exposes `host` by ACME, as a document of a source.
    fn exposed_service(name: &str, host: &str) -> String {
        format!(
            "apiVersion: kith.dev/v1\nkind: Service\nmetadata: {{ name: {name}, namespace: shop }}\n\
             spec: {{ selector: {{ app: {name} }}, ports: [{{ port: 80 }}], expose: {{ host: {host}, via: edge }} }}\n---\n"
        )
    }

    /// An authority that refuses every request at once and counts the connections it gets. With
    /// `holds_first`, the first connection is kept open unanswered (the order it carries hangs until
    /// `held` is cleared).
    struct Refuser {
        base: String,
        hits: Arc<std::sync::atomic::AtomicUsize>,
        held: Arc<Mutex<Vec<TcpStream>>>,
    }

    async fn refuser(holds_first: bool) -> Refuser {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncReadExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://127.0.0.1:{}/directory", listener.local_addr().unwrap().port());
        let hits = Arc::new(AtomicUsize::new(0));
        let held = Arc::new(Mutex::new(Vec::new()));
        let (count, keep) = (hits.clone(), held.clone());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let n = count.fetch_add(1, Ordering::SeqCst);
                if holds_first && n == 0 {
                    keep.lock().unwrap().push(socket);
                    continue;
                }
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let refused =
                        b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    let _ = socket.write_all(refused).await;
                });
            }
        });
        Refuser { base, hits, held }
    }

    /// Holds `what` until `done` says so, or panics after twenty seconds.
    async fn settles(what: &str, done: impl Fn() -> bool) {
        let wait = async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(20), wait).await.is_err() {
            panic!("{what}");
        }
    }

    /// An order the authority refuses at once does not start the next batch at once: the batches that
    /// ran in two seconds are the account's, the refused order's and one that asked nothing (audit,
    /// the loop was woken at once after every batch, however little it did).
    #[tokio::test]
    async fn a_refused_order_does_not_wake_the_loop_again_at_once() {
        let shared = leader_with_services("refused-batches", &exposed_service("nas", "nas.example.org")).await;
        let refuser = refuser(false).await;
        BATCHES.with(|n| n.set(0));
        let (stop, stopping) = watch::channel(false);
        let looping = tokio::spawn(run(shared.clone(), Some(refuser.base.clone()), None, stopping));
        let asked = refuser.hits.clone();
        settles("the refused host is asked", || {
            asked.load(std::sync::atomic::Ordering::SeqCst) >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let batches = BATCHES.with(|n| n.get());
        stop.send(true).unwrap();
        looping.await.unwrap();
        assert!(
            batches <= 3,
            "{batches} batches in two seconds: a batch that asked nothing wakes the loop at once"
        );
        assert_eq!(
            refuser.hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the refused host is asked once"
        );
    }

    /// An `ordering` status whose node no longer orders is not an order asked: the host is asked by this
    /// leader now (audit, the status of a node that lost the lead held every node off for an hour).
    #[tokio::test]
    async fn an_ordering_status_of_a_node_that_no_longer_orders_is_not_an_ask() {
        let shared = leader_with_services("stale-ordering", &exposed_service("nas", "stale.example.org")).await;
        let said = kith_store::Command::Patch {
            statuses: vec![(
                "Service/shop/nas".to_string(),
                serde_json::Map::from_iter([(
                    "tls".to_string(),
                    json!({ "state": "ordering", "by": "gone", "at": now() }),
                )]),
            )],
        };
        shared.submit(said).await.unwrap();
        let refuser = refuser(false).await;
        let (stop, stopping) = watch::channel(false);
        let looping = tokio::spawn(run(shared.clone(), Some(refuser.base.clone()), None, stopping));
        let asked = refuser.hits.clone();
        settles("the host is asked by this leader", || {
            asked.load(std::sync::atomic::Ordering::SeqCst) >= 1
        })
        .await;
        stop.send(true).unwrap();
        looping.await.unwrap();
    }

    /// A host removed while an earlier order hangs is not ordered when its turn comes: the batch looks at
    /// the store again before each order (audit: put() would write a Secret no Service names).
    #[tokio::test]
    async fn a_host_removed_while_an_earlier_order_hangs_is_not_ordered() {
        let source =
            exposed_service("first", "a-first.example.org") + &exposed_service("second", "b-second.example.org");
        let shared = leader_with_services("recheck-order", &source).await;
        let refuser = refuser(true).await;
        let (stop, stopping) = watch::channel(false);
        let looping = tokio::spawn(run(shared.clone(), Some(refuser.base.clone()), None, stopping));
        let asked = refuser.hits.clone();
        settles("the first host's order is under way", || {
            asked.load(std::sync::atomic::Ordering::SeqCst) == 1
        })
        .await;
        let gone = kith_store::Command::Delete {
            key: "Service/shop/second".into(),
        };
        shared.submit(gone).await.unwrap();
        refuser.held.lock().unwrap().clear();
        tokio::time::sleep(Duration::from_secs(3)).await;
        let hits = refuser.hits.load(std::sync::atomic::Ordering::SeqCst);
        stop.send(true).unwrap();
        looping.await.unwrap();
        assert_eq!(hits, 1, "the host removed meanwhile is asked anyway");
    }

    /// A host given a good certificate by hand while an earlier order hangs is not ordered over: the store
    /// is read again before each order (audit: the applied Secret was overwritten).
    #[tokio::test]
    async fn a_host_given_a_good_certificate_meanwhile_is_not_ordered() {
        let source =
            exposed_service("first", "a-first.example.org") + &exposed_service("second", "b-second.example.org");
        let shared = leader_with_services("recheck-cert", &source).await;
        let refuser = refuser(true).await;
        let (stop, stopping) = watch::channel(false);
        let looping = tokio::spawn(run(shared.clone(), Some(refuser.base.clone()), None, stopping));
        let asked = refuser.hits.clone();
        settles("the first host's order is under way", || {
            asked.load(std::sync::atomic::Ordering::SeqCst) == 1
        })
        .await;
        // (Another issuer's, which an acme host keeps; the LAN CA's it does not.)
        let (chain, key) = other_issuers_certificate("b-second.example.org");
        let applied = serde_json::from_value::<Resource>(json!({
            "apiVersion": "kith.dev/v1", "kind": "Secret",
            "metadata": { "name": "tls-b-second.example.org", "namespace": "shop" },
            "spec": { "data": { "tls.crt": chain, "tls.key": key } },
        }))
        .unwrap()
        .validated()
        .unwrap();
        let command = kith_store::Command::Apply {
            resources: vec![applied],
            at: now(),
        };
        shared.submit(command).await.unwrap();
        refuser.held.lock().unwrap().clear();
        tokio::time::sleep(Duration::from_secs(3)).await;
        let hits = refuser.hits.load(std::sync::atomic::Ordering::SeqCst);
        let kept = shared
            .store
            .lock()
            .unwrap()
            .store
            .get("Secret/shop/tls-b-second.example.org")
            .map(|secret| secret.spec["data"]["tls.crt"].clone());
        stop.send(true).unwrap();
        looping.await.unwrap();
        assert_eq!(hits, 1, "the host given a certificate meanwhile is not asked");
        assert_eq!(kept, Some(json!(chain)), "the certificate applied by hand is kept");
    }

    /// An `ordering` status this node wrote, for a host this process has not asked for, older than the order
    /// limit, is no ask: the order it was for has ended, and the host is asked again (the bounded hold of the
    /// same case is `this_nodes_own_leftover_ordering_holds_its_host_for_the_order_limit_only`).
    #[tokio::test]
    async fn an_ordering_status_this_node_wrote_is_asked_again_once_the_order_limit_passed() {
        let shared = leader_with_services("own-ordering", &exposed_service("nas", "own.example.org")).await;
        let me = shared.members.me().to_string();
        let said = kith_store::Command::Patch {
            statuses: vec![(
                "Service/shop/nas".to_string(),
                serde_json::Map::from_iter([(
                    "tls".to_string(),
                    json!({ "state": "ordering", "by": me, "at": now() - ORDER_LIMIT - 60 }),
                )]),
            )],
        };
        shared.submit(said).await.unwrap();
        let refuser = refuser(false).await;
        let (stop, stopping) = watch::channel(false);
        let looping = tokio::spawn(run(shared.clone(), Some(refuser.base.clone()), None, stopping));
        let asked = refuser.hits.clone();
        settles("the host is asked again by this process", || {
            asked.load(std::sync::atomic::Ordering::SeqCst) >= 1
        })
        .await;
        stop.send(true).unwrap();
        looping.await.unwrap();
    }

    /// Whether the batches wait after one ended: a change in the store that came while it ran is what the
    /// next one may be waiting for, so it is not held after (audit: a change during a batch waited a minute).
    #[test]
    fn a_store_change_during_a_batch_is_not_held_after_it() {
        assert!(
            ended_hold(Progress::Idle, false),
            "a batch that made no order waits for a change or a minute"
        );
        assert!(
            !ended_hold(Progress::Idle, true),
            "a change came while it ran: the next batch starts"
        );
        assert!(
            !ended_hold(Progress::Made, false),
            "a batch that made an order is followed at once"
        );
        assert!(
            ended_hold(Progress::Refused, true),
            "a refused account write holds, whatever changed (the refusal is itself a change)"
        );
    }

    /// A certificate for `host` from an issuer that is not the LAN CA (self-signed): what an authority or
    /// the owner's own gives, as (chain, key).
    fn other_issuers_certificate(host: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![host.to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (cert.pem(), key.serialize_pem())
    }

    /// The exposed host `host` of `shared`'s cluster, as its batches see it.
    fn exposed_of(shared: &Shared, host: &str) -> Exposed {
        let prefix = crate::mesh::prefix(&shared.cluster.as_ref().unwrap().me.ca);
        let (hosts, _) = exposed(&shared.store.lock().unwrap().store, prefix);
        hosts.get(host).cloned().expect("the host is exposed")
    }

    /// An acme host whose Secret holds a fresh LAN CA certificate (from when it was `issuer: cluster`) is asked
    /// for through `order_batch`; one holding a fresh certificate of another issuer is not ordered over. The
    /// same helper (`kept_for`) decides what `look_at` wants, so the move from cluster to acme is not undone
    /// (audit: a fresh LAN certificate was skipped until it ran down).
    #[tokio::test]
    async fn order_batch_asks_for_an_acme_host_holding_a_lan_certificate_not_another_issuers() {
        for lan in [true, false] {
            let (host, tag): (&'static str, &str) = if lan {
                ("moved-to-acme.example.org", "moved-lan")
            } else {
                ("other-issuer.example.org", "moved-other")
            };
            let shared = leader_with_services(tag, &exposed_service("nas", host)).await;
            let prefix = crate::mesh::prefix(&shared.cluster.as_ref().unwrap().me.ca);
            let (chain, key) = if lan {
                crate::pki::Ca::create()
                    .unwrap()
                    .lan(&["example.org".to_string()])
                    .unwrap()
                    .issue_host(host, now(), Duration::from_secs(30 * 86_400))
                    .unwrap()
            } else {
                other_issuers_certificate(host)
            };
            let applied = serde_json::from_value::<Resource>(json!({
                "apiVersion": "kith.dev/v1", "kind": "Secret",
                "metadata": { "name": format!("tls-{host}"), "namespace": "shop" },
                "spec": { "data": { "tls.crt": chain, "tls.key": key } },
            }))
            .unwrap()
            .validated()
            .unwrap();
            shared
                .submit(kith_store::Command::Apply {
                    resources: vec![applied],
                    at: now(),
                })
                .await
                .unwrap();
            let of = exposed_of(&shared, host);
            if lan {
                assert!(
                    say(
                        &shared,
                        &of.service,
                        json!({
                            "state": "ready", "secret": tls_secret(host, &of), "source": "cluster", "at": now()
                        })
                    )
                    .await
                );
            }
            let (base, asked) = crate::acme::tests::authority(host, |_, answer| answer.clone()).await;
            let account = acme::Account::from_pkcs8(&acme::Account::generate().unwrap()).unwrap();
            let halt = Arc::new(AtomicBool::new(false));
            let (_, _) = order_batch(
                shared.clone(),
                prefix,
                halt,
                format!("{base}/directory"),
                Some(account),
                vec![(host.to_string(), of)],
                false,
                0,
                Batch::default(),
            )
            .await;
            let went = !asked.lock().unwrap().is_empty();
            assert_eq!(
                went,
                lan,
                "a host holding a fresh {} certificate: asked for is {}",
                if lan { "LAN CA" } else { "other issuer's" },
                lan
            );
        }
    }

    #[test]
    fn recreating_the_same_revision_refreshes_the_certificate_in_the_warning() {
        let host = "nas.example.org";
        let mut store = Store::default();
        store.at(Some(10));
        let service = Resource::from_source(&exposed_service("nas", host))
            .unwrap()
            .remove(0)
            .unwrap();
        let name = service.key();
        store.apply(service).unwrap();
        let key = "Secret/shop/tls-nas.example.org";
        store
            .set_status(
                &name,
                Some(json!({"tls":{"source":"acme","secret":key,"state":"ready","at":10}})),
            )
            .unwrap();
        let mut first = None;
        for _ in 0..2 {
            store
                .apply(tls_resource(key, json!({"tls.crt":"retired"})).unwrap())
                .unwrap();
            if first.is_some() {
                let of = exposed(&store, kith_mesh::prefix(b"ca")).0.remove(host).unwrap();
                assert_eq!(
                    acme_revision(&store, &of, key),
                    None,
                    "a recreation is not the original issuance"
                );
            }
            let (chain, private) = other_issuers_certificate(host);
            store
                .apply(tls_resource(key, json!({"tls.crt":chain, "tls.key":private})).unwrap())
                .unwrap();
            let (wanted, _, changes) = look_at(&store, kith_mesh::prefix(b"ca"), &Web::default(), false, now());
            assert!(wanted.is_empty());
            assert_eq!(changes.len(), 1);
            let tls = &changes[0].1;
            assert_eq!(tls["uncertainRevision"], 2);
            assert_eq!(tls["certificate"], crate::os::sha256(chain.as_bytes()));
            assert_ne!(first.as_ref(), Some(&tls["renew"]));
            first = Some(tls["renew"].clone());
            store.set_status(&name, Some(json!({"tls":tls}))).unwrap();
            store.delete(key).unwrap();
        }
    }

    #[tokio::test]
    async fn an_uncertain_renewal_warns_twice_and_keeps_serving_until_opt_in() {
        const DAY: u64 = 86_400;
        let host = "legacy.example.org";
        let shared = leader_with_services("legacy-expiry", &exposed_service("nas", host)).await;
        let prefix = crate::mesh::prefix(&shared.cluster.as_ref().unwrap().me.ca);
        let of = exposed_of(&shared, host);
        let key = tls_secret(host, &of);
        let pair = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![host.into()]).unwrap();
        let clock = std::time::SystemTime::now();
        params.not_before = (clock - Duration::from_secs(61 * DAY)).into();
        params.not_after = (clock + Duration::from_secs(29 * DAY)).into();
        let cert = params.self_signed(&pair).unwrap();
        let (start, end) = validity(cert.der()).unwrap();
        let secrets = [
            json!({"tls.crt": "retired"}),
            json!({"tls.crt": cert.pem(), "tls.key": pair.serialize_pem()}),
        ];
        for data in secrets {
            let resource = tls_resource(&key, data).unwrap();
            shared
                .submit(kith_store::Command::Apply {
                    resources: vec![resource],
                    at: start,
                })
                .await
                .unwrap();
        }
        let held = || shared.store.lock().unwrap().store.get(&key).unwrap().clone();
        let changed = shared
            .store
            .lock()
            .unwrap()
            .store
            .history(&key)
            .unwrap()
            .last()
            .unwrap()
            .at;
        assert_eq!(held().metadata.revision, Some(2));
        assert!(
            say(
                &shared,
                &of.service,
                json!({"source":"acme", "at":changed, "secret":key, "state":"ready"})
            )
            .await
        );
        let inspect = |at| {
            let state = shared.store.lock().unwrap();
            let web = Web::default();
            let (wanting, _, changes) = look_at(&state.store, prefix, &web, false, at);
            assert!(web.certificates.0.lock().unwrap().contains_key(host));
            (wanting, changes)
        };
        for (days, count) in [(30, 1), (29, 2)] {
            let at = end - days * DAY;
            let (wanting, changes) = inspect(at);
            assert!(wanting.is_empty());
            assert_eq!(
                changes.len(),
                1,
                "the operator needs an ownership warning at {days} days"
            );
            let (name, tls) = &changes[0];
            assert_eq!(name, &of.service);
            assert_eq!(tls["state"], "owner-unknown");
            assert_eq!(tls["expires"], kith_api::store::rfc3339(end));
            assert_eq!(tls["uncertainRevision"], 2);
            assert!(
                tls["renew"]
                    .as_str()
                    .unwrap()
                    .starts_with("kith renew-tls nas --namespace shop --revision 2 --certificate ")
            );
            assert_eq!(tls["events"].as_array().unwrap().len(), count);
            assert_eq!(tls["events"][0]["reason"], "UnknownOwner");
            assert_eq!(tls["events"][0]["at"], end - 30 * DAY);
            if count == 2 {
                assert_eq!(tls["events"][1]["reason"], "Expiring");
                assert_eq!(tls["events"][1]["at"], at);
            }
            assert!(say(&shared, name, tls.clone()).await);
            assert!(inspect(at).1.is_empty(), "a fresh observer must not repeat an event");
        }
        for at in [start, end, end + DAY] {
            let (wanting, changes) = inspect(at);
            assert!(wanting.is_empty() && changes.is_empty());
        }
        let (base, asked) = crate::acme::tests::authority(host, |_, answer| answer.clone()).await;
        let batch = || {
            order_batch(
                shared.clone(),
                prefix,
                Arc::new(AtomicBool::new(false)),
                format!("{base}/directory"),
                Some(acme::Account::from_pkcs8(&acme::Account::generate().unwrap()).unwrap()),
                vec![(host.into(), of.clone())],
                false,
                0,
                Batch::default(),
            )
        };
        batch().await;
        assert!(
            asked.lock().unwrap().is_empty(),
            "even a queued order must recheck ownership"
        );
        let mut adopted = held();
        assert_eq!(adopted.metadata.revision, Some(2));
        adopted.metadata.annotations.insert(ISSUED.into(), "3".into());
        shared
            .submit(kith_store::Command::Apply {
                resources: vec![adopted],
                at: now(),
            })
            .await
            .unwrap();
        assert_eq!(inspect(end - 29 * DAY).0.len(), 1);
        batch().await;
        assert!(!asked.lock().unwrap().is_empty());
        let renewed = held();
        assert_eq!(renewed.metadata.revision, Some(4));
        assert_eq!(renewed.metadata.annotations[ISSUED], "4");
        assert!(renewed.spec["data"]["tls.crt"] != cert.pem());
        let state = shared.store.lock().unwrap();
        let tls = &state.store.get(&of.service).unwrap().status.as_ref().unwrap()["tls"];
        assert_eq!(tls["state"], "ready");
        assert!(tls.get("renew").is_none());
    }

    /// A batch asked to halt orders no host, and gives its state back whole: `tried` is kept for when this node
    /// orders again, so a lost lead does not ask again at once (audit).
    #[tokio::test]
    async fn a_batch_asked_to_halt_orders_no_host_and_keeps_its_state() {
        let host = "halted.example.org";
        let shared = leader_with_services("halted", &exposed_service("nas", host)).await;
        let prefix = crate::mesh::prefix(&shared.cluster.as_ref().unwrap().me.ca);
        let of = exposed_of(&shared, host);
        let (base, asked) = crate::acme::tests::authority(host, |_, answer| answer.clone()).await;
        let account = acme::Account::from_pkcs8(&acme::Account::generate().unwrap()).unwrap();
        let mut state = Batch::default();
        state.tried.insert("earlier.example.org".to_string(), 42);
        let halt = Arc::new(AtomicBool::new(true));
        let (back, progress) = order_batch(
            shared.clone(),
            prefix,
            halt,
            format!("{base}/directory"),
            Some(account),
            vec![(host.to_string(), of)],
            false,
            0,
            state,
        )
        .await;
        assert!(asked.lock().unwrap().is_empty(), "no host is asked");
        assert_eq!(progress, Progress::Idle);
        assert_eq!(
            back.tried.get("earlier.example.org"),
            Some(&42),
            "the state comes back whole"
        );
    }

    /// This node's own leftover `ordering`, from a process that ended (so `tried` is empty), holds its host for
    /// the order limit at most, not an hour: a restart mid-order asks again once that limit has passed (audit).
    #[tokio::test]
    async fn this_nodes_own_leftover_ordering_holds_its_host_for_the_order_limit_only() {
        let host = "leftover.example.org";
        let refuser = refuser(false).await;
        let account = acme::Account::from_pkcs8(&acme::Account::generate().unwrap()).unwrap();
        // Independent starts. Replacing a live claim with an older one is itself refused.
        for (age, asked_expected) in [(100_u64, false), (ORDER_LIMIT + 100, true)] {
            let tag = format!("leftover-own-{age}");
            let shared = leader_with_services(&tag, &exposed_service("nas", host)).await;
            let me = shared.members.me().to_string();
            let of = exposed_of(&shared, host);
            let mut tried = BTreeMap::new();
            let said = kith_store::Command::Patch {
                statuses: vec![(
                    "Service/shop/nas".to_string(),
                    serde_json::Map::from_iter([(
                        "tls".to_string(),
                        json!({ "state": "ordering", "by": me, "at": now() - age }),
                    )]),
                )],
            };
            shared.submit(said).await.unwrap();
            let before = refuser.hits.load(std::sync::atomic::Ordering::SeqCst);
            order(&shared, &refuser.base, &account, host, &of, &mut tried, BETWEEN_ORDERS).await;
            let went = refuser.hits.load(std::sync::atomic::Ordering::SeqCst) > before;
            assert_eq!(went, asked_expected, "a leftover {age} s old");
        }
    }

    /// A stored Cluster that names a public domain (an older binary took it) is read without it:
    /// the ingress names only the domains the CA may sign for, and none of a public one.
    #[test]
    fn a_stored_public_lan_domain_is_left_out_of_the_ingress_domains() {
        let mut store = kith_api::store::Store::default();
        let cluster = kith_api::Resource::from_source(
            "apiVersion: kith.dev/v1\nkind: Cluster\nmetadata: { name: home }\nspec: { lanDomains: [com, corp.example] }\n",
        )
        .unwrap()
        .remove(0)
        .unwrap();
        store.apply_all(vec![cluster]).unwrap();
        assert_eq!(lan_domains(&store), ["corp.example"]);
    }

    /// A fresh certificate on an `issuer: cluster` host that the LAN CA did not sign (the owner applied it) is
    /// kept: it is not wanted, and the cluster CA does not write over it, key and all (audit).
    #[tokio::test]
    async fn a_cluster_host_keeps_a_fresh_certificate_the_lan_ca_did_not_sign() {
        use crate::cluster::{Cluster, pinned_peer};
        let ca = crate::pki::Ca::create().unwrap();
        let control = Cluster::new(pinned_peer::node(&ca, "a"), Some(ca)).unwrap();
        let shared = pinned_peer::shared_of("cluster-keeps", control, &[]).await;
        let id = shared.raft.metrics().borrow().id;
        shared
            .raft
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leads")
            .await
            .unwrap();
        let source = "apiVersion: kith.dev/v1\nkind: Service\nmetadata: { name: nas, namespace: shop }\n\
             spec: { selector: { app: nas }, ports: [{ port: 80 }], expose: { host: nas.home.lan, via: edge, issuer: cluster } }\n";
        let resources = Resource::from_source(source).unwrap().into_iter().map(Result::unwrap);
        shared
            .submit(kith_store::Command::Apply {
                resources: resources.collect(),
                at: now(),
            })
            .await
            .unwrap();
        let (chain, key) = other_issuers_certificate("nas.home.lan");
        let applied = serde_json::from_value::<Resource>(json!({
            "apiVersion": "kith.dev/v1", "kind": "Secret",
            "metadata": { "name": "tls-nas.home.lan", "namespace": "shop" },
            "spec": { "data": { "tls.crt": chain, "tls.key": key } },
        }))
        .unwrap()
        .validated()
        .unwrap();
        shared
            .submit(kith_store::Command::Apply {
                resources: vec![applied],
                at: now(),
            })
            .await
            .unwrap();
        let prefix = crate::mesh::prefix(&shared.cluster.as_ref().unwrap().me.ca);
        let t0 = now();
        let of = exposed_of(&shared, "nas.home.lan");
        let (wanting, _, _) = {
            let state = shared.store.lock().unwrap();
            look_at(&state.store, prefix, &Web::default(), false, t0)
        };
        assert!(
            !wanting.iter().any(|(host, _)| host == "nas.home.lan"),
            "a fresh certificate the LAN CA did not sign is kept on a cluster host, not wanted"
        );
        let before = secret(&shared.store.lock().unwrap().store, "Secret/shop/tls-nas.home.lan");
        let held = shared.cluster.as_ref().unwrap().ca.as_ref().unwrap();
        issue_cluster(
            &shared,
            held,
            "nas.home.lan",
            &of,
            Duration::from_secs(600),
            t0,
            &mut BTreeMap::new(),
        )
        .await;
        let after = secret(&shared.store.lock().unwrap().store, "Secret/shop/tls-nas.home.lan");
        assert_eq!(
            after, before,
            "the cluster CA does not write over the certificate it did not sign"
        );
    }

    /// A refused account write, through `run`: the store's changes that come after it (each wakes the loop)
    /// start no batch within the minute after the refusal (audit: a change cleared the hold).
    #[tokio::test]
    async fn a_refused_account_write_starts_no_batch_for_a_minute_through_run() {
        let host = "refused-account.example.org";
        let shared = leader_with_services("refused-account", &exposed_service("nas", host)).await;
        REFUSE_ACCOUNT.with(|refuse| refuse.set(true));
        let before = BATCHES.with(|n| n.get());
        let (stop, stopping) = watch::channel(false);
        // (Nothing is asked: the account write is refused before any order.)
        let looping = tokio::spawn(run(
            shared.clone(),
            Some("http://127.0.0.1:9/directory".to_string()),
            None,
            stopping,
        ));
        settles("the first batch is refused", || BATCHES.with(|n| n.get()) > before).await;
        for n in 0..4 {
            let said = kith_store::Command::Patch {
                statuses: vec![(
                    "Service/shop/nas".to_string(),
                    serde_json::Map::from_iter([(
                        "tls".to_string(),
                        json!({ "state": "error", "message": format!("change {n}"), "by": "elsewhere", "at": now() }),
                    )]),
                )],
            };
            shared.submit(said).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let started = BATCHES.with(|n| n.get()) - before;
        stop.send(true).unwrap();
        looping.await.unwrap();
        REFUSE_ACCOUNT.with(|refuse| refuse.set(false));
        assert_eq!(
            started, 1,
            "no batch starts within the minute after a refused account write"
        );
    }

    /// Through `run`: a node that stops ordering while its first host's order is slow does not go on to the
    /// second host, and asks for it only once it orders again (audit: the halt is set and cleared by the loop).
    #[tokio::test]
    async fn run_halts_at_the_next_host_when_the_node_stops_ordering_and_asks_again_once_it_orders() {
        let source =
            exposed_service("first", "a-first.example.org") + &exposed_service("second", "b-second.example.org");
        let shared = leader_with_services("halt-through-run", &source).await;
        let refuser = refuser(true).await;
        let (stop, stopping) = watch::channel(false);
        let looping = tokio::spawn(run(shared.clone(), Some(refuser.base.clone()), None, stopping));
        let asked = refuser.hits.clone();
        settles("the first host's order is under way", || {
            asked.load(std::sync::atomic::Ordering::SeqCst) == 1
        })
        .await;
        let serves = |ingress: bool| kith_store::Command::Patch {
            statuses: vec![(
                "Node/edge".to_string(),
                serde_json::Map::from_iter([("serves".to_string(), json!({ "ingress": ingress }))]),
            )],
        };
        // The node stops ordering, and the slow order ends: the batch stops before the second host.
        shared.submit(serves(false)).await.unwrap();
        refuser.held.lock().unwrap().clear();
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the second host is not asked while this node does not order"
        );
        // It orders again: the second host is asked.
        shared.submit(serves(true)).await.unwrap();
        settles("the second host is asked once this node orders again", || {
            asked.load(std::sync::atomic::Ordering::SeqCst) >= 2
        })
        .await;
        stop.send(true).unwrap();
        looping.await.unwrap();
    }
}
