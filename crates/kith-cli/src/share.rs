//! `kith share`: a link to one Service, for a while, through an ingress node of the cluster's own.
//!
//! It makes a second Service with the first one's selector and ports, exposed at a host that only
//! the link opens (`expose.link`): the first is left as it is, and deleting the second ends it. The
//! key is in the link and nowhere else: the store has its hash.

use super::{Backend, DEFAULT_NAMESPACE, Resource, fail};
use clap::Args;
use ring::rand::SecureRandom;
use serde_json::json;
use std::process::ExitCode;

/// Marks the Service a share made; its value is the Service that is shared.
const SHARES: &str = "kith.dev/share";
/// The longest a link may be good for.
const LONGEST: u64 = 30 * 86_400;

#[derive(Args)]
pub struct Share {
    /// The Service to share
    service: String,
    /// The name it is reached at, whose DNS points at a node that serves ingress; `*.DOMAIN` makes up the first part
    #[arg(long, value_name = "HOST")]
    host: String,
    /// How long the link is good for: a number and m, h or d
    #[arg(long = "for", value_name = "TIME", default_value = "4h")]
    time: String,
    #[arg(short, long, default_value = DEFAULT_NAMESPACE)]
    namespace: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn random<const N: usize>() -> Result<String, String> {
    let mut bytes = [0; N];
    match ring::rand::SystemRandom::new().fill(&mut bytes) {
        Ok(()) => Ok(hex(&bytes)),
        Err(_) => fail("this machine gives no random bytes"),
    }
}

/// The Service that shares `of` at `host` for who has `key`, until `until`.
fn shared(of: &Resource, name: &str, host: &str, key: &str, until: u64) -> Result<Resource, String> {
    let selector = &of.spec["selector"];
    if selector.as_object().is_none_or(serde_json::Map::is_empty) {
        return fail(format!(
            "{} selects no Workload of this cluster: there is nothing to share",
            of.key()
        ));
    }
    let tcp = |port: &&serde_json::Value| port["protocol"].as_str().is_none_or(|p| !p.eq_ignore_ascii_case("udp"));
    let ports = of.spec["ports"].as_array().into_iter().flatten();
    let Some(port) = ports.clone().find(tcp) else {
        return fail(format!("{} has no TCP port: a link is opened in a browser", of.key()));
    };
    let hash = hex(ring::digest::digest(&ring::digest::SHA256, key.as_bytes()).as_ref());
    let resource = json!({
        "apiVersion": "kith.dev/v1", "kind": "Service",
        "metadata": { "name": name, "namespace": of.metadata.namespace, "revision": 0,
                      "labels": { SHARES: of.metadata.name } },
        "spec": { "selector": selector, "ports": [port],
                  "expose": { "host": host, "via": "edge", "link": { "key": hash, "until": until } } },
    });
    kith_yaml::from_value::<Resource>(&resource)
        .or_else(fail)?
        .validated()
        .or_else(fail)
}

/// Is `service` one a link opened, whose time is over?
fn ended(service: &Resource, now: u64) -> bool {
    let until = service.spec["expose"]["link"]["until"].as_u64();
    until.is_some_and(|until| until <= now)
}

/// The Service that has `host`: a share that has ended gives its up.
fn holder(services: &[Resource], host: &str, now: u64) -> Option<String> {
    let has = |service: &&Resource| {
        let its = service.spec["expose"]["host"].as_str();
        its.is_some_and(|its| its.eq_ignore_ascii_case(host)) && !ended(service, now)
    };
    services.iter().find(has).map(Resource::key)
}

pub fn share(s: &Share, backend: &Backend) -> Result<ExitCode, String> {
    let time = kith_api::kinds::every(&s.time).filter(|time| (60..=LONGEST).contains(time));
    let Some(time) = time else {
        return fail(format!("--for {}: from 1m to 30d, as `90m`, `4h` or `2d`", s.time));
    };
    let of = backend.get(&format!("Service/{}/{}", s.namespace, s.service))?;
    let now = kith_api::store::now();
    // (Who may not list them all is told nothing of the others.)
    let others = backend.list(Some("Service")).unwrap_or_default();
    let part = random::<5>()?;
    let host = match s.host.strip_prefix("*.") {
        Some(domain) => format!("{part}.{domain}"),
        None => s.host.clone(),
    };
    if let Some(other) = holder(&others, &host, now) {
        return fail(format!(
            "{other} has the host {host}: nothing is shared. Take another, or `kith delete` that Service first"
        ));
    }
    let name: String = s.service.chars().take(44).collect();
    let name = format!("{}-share-{part}", name.trim_end_matches('-'));
    let key = random::<16>()?;
    let until = now + time;
    let made = shared(&of, &name, &host, &key, until)?;
    let key_of = made.key();
    if backend.create(made)?.is_none() {
        return fail(format!("{key_of} is there already: run it again"));
    }
    println!("https://{host}/?kith-share={key}");
    eprintln!(
        "{} is shared until {}, to who has this link: it is shown once, and kept nowhere. The first visit may wait a \
         minute for the certificate. `kith delete service/{name} -n {}` ends it sooner.",
        of.key(),
        kith_api::store::rfc3339(until),
        s.namespace
    );
    let ended: Vec<String> = others
        .iter()
        .filter(|r| r.metadata.labels.contains_key(SHARES) && ended(r, now))
        .map(Resource::key)
        .collect();
    if !ended.is_empty() {
        eprintln!(
            "These links have ended, and their Services can go: {}",
            ended.join(", ")
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One fixed name is shared again and again: while its last link is good that is said, not a
    /// second link printed that opens nothing; once it has ended the name is free.
    #[test]
    fn a_host_is_shared_again_once_its_last_link_has_ended() {
        let host = json!({ "expose": { "host": "Demo.example.org", "link": { "key": "x", "until": 100 } } });
        let there = [
            service(host),
            service(json!({ "expose": { "host": "web.example.org" } })),
        ];
        assert_eq!(
            holder(&there, "demo.example.org", 99).as_deref(),
            Some("Service/team/web")
        );
        assert_eq!(holder(&there, "demo.example.org", 100), None);
        assert!(holder(&there, "web.example.org", 100).is_some());
        assert_eq!(holder(&there, "new.example.org", 1), None);
    }

    fn service(spec: serde_json::Value) -> Resource {
        let resource = json!({ "apiVersion": "kith.dev/v1", "kind": "Service",
                               "metadata": { "name": "web", "namespace": "team" }, "spec": spec });
        serde_json::from_value(resource).unwrap()
    }

    #[test]
    fn a_share_is_a_service_of_its_own_with_the_hash_of_the_key() {
        let of = service(
            json!({ "selector": { "app": "web" }, "ports": [{ "port": 53, "protocol": "udp" }, { "port": 80, "targetPort": 8080 }],
                                 "expose": { "host": "web.example.org", "via": "edge" } }),
        );
        let made = shared(&of, "web-share-1", "x.share.example.org", "the key", 99).unwrap();
        assert_eq!(made.key(), "Service/team/web-share-1");
        assert_eq!(made.metadata.revision, Some(0), "it takes no other Service's place");
        assert_eq!(made.spec["selector"], json!({ "app": "web" }));
        assert_eq!(made.spec["ports"], json!([{ "port": 80, "targetPort": 8080 }]));
        assert_eq!(made.spec["expose"]["host"], "x.share.example.org");
        assert_eq!(made.spec["expose"]["link"]["until"], 99);
        let text = serde_json::to_string(&made).unwrap();
        assert!(!text.contains("the key"), "{text}");
        for (spec, why) in [
            (json!({ "ports": [{ "port": 80 }] }), "selects no Workload"),
            (
                json!({ "selector": { "app": "web" }, "ports": [{ "port": 53, "protocol": "udp" }] }),
                "no TCP port",
            ),
        ] {
            let said = shared(&service(spec), "x", "x.example.org", "k", 9).unwrap_err();
            assert!(said.contains(why), "{said}");
        }
    }
}
