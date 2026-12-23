//! After a successful withdrawal the CLI asks this machine to check the
//! named records directly on every known machine. Send peers only the keys.
use super::{PATH, Peer, Shared, control};
use crate::{
    access::Caller,
    api::{self, ApiError},
};
use axum::{
    Extension, Json,
    extract::{ConnectInfo, State},
    http::StatusCode,
};
use kith_api::{Resource, kinds::Verb, store::Store};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

type Records = BTreeMap<String, Option<Resource>>;

fn valid(keys: &[String]) -> bool {
    !keys.is_empty()
        && keys.len() <= 256
        && keys.iter().all(|key| {
            key.split_once('/')
                .is_some_and(|(kind, _)| kind == "Node" || kith_store::ACCESS_KINDS.contains(&kind))
        })
}

fn read(store: &Store, keys: &[String]) -> Records {
    keys.iter()
        .map(|k| {
            let mut value = store.get(k).cloned();
            if let Some(r) = &mut value {
                r.status = None;
            }
            (k.clone(), value)
        })
        .collect()
}

fn digest(records: &Records) -> Result<Vec<u8>, StatusCode> {
    let bytes = serde_json::to_vec(records).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref().to_vec())
}

pub(crate) async fn observed(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Json(keys): Json<Vec<String>>,
) -> Result<Vec<u8>, StatusCode> {
    if !valid(&keys) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let data = {
        let state = shared.store.lock().expect("nothing panics holding the store");
        if !control(&state.store, &peer) {
            return Err(StatusCode::FORBIDDEN);
        }
        read(&state.store, &keys)
    };
    digest(&data)
}

pub(crate) async fn check(
    State(shared): State<Arc<Shared>>,
    Extension(caller): Extension<Caller>,
    Json(expected): Json<Records>,
) -> api::Reply<BTreeSet<String>> {
    let keys: Vec<_> = expected.keys().cloned().collect();
    if !valid(&keys) {
        return Err(ApiError::Refused("expected access or Node keys".into()));
    }
    // The result names machines, including those we could not contact.
    // Check all rights against one set of grants, even for a batch.
    api::allowed(&shared, &caller, |_| {
        let mut rights = Vec::with_capacity(keys.len() + 1);
        rights.push((Verb::List, "Node".into(), None, None));
        rights.extend(keys.iter().map(|key| api::right_of(Verb::Get, key)));
        rights
    })?;
    if shared.view.borrow().is_some() {
        return Err(ApiError::Refused("ask a control node for confirmation".into()));
    }
    let me = crate::access_sign::me(&shared);
    let mut missing = BTreeSet::new();
    let mut targets = vec![];
    {
        let state = shared.store.lock().expect("nothing panics holding the store");
        if read(&state.store, &keys) != expected {
            missing.insert(me.to_owned());
        }
        for n in state.store.list(Some("Node")) {
            let name = &n.metadata.name;
            if name == me || !n.status.as_ref().is_some_and(|s| s["raftId"].is_string()) {
                continue;
            }
            missing.insert(name.clone());
            if let Some(to) = crate::view::Upstream::of(n)
                && to.certificate.is_some()
            {
                targets.push(to);
            }
        }
    }
    let Some(cluster) = shared.cluster.as_ref() else {
        return Ok(Json(missing));
    };
    let wanted = digest(&expected).map_err(|_| ApiError::Refused("could not compare access records".into()))?;
    let keys = Arc::new(keys);
    let mut tasks = tokio::task::JoinSet::new();
    const PARALLEL: usize = 4;
    let mut open = targets.into_iter();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        while tasks.len() < PARALLEL {
            let Some(to) = open.next() else {
                break;
            };
            let Ok(client) = cluster.to(&to) else {
                continue;
            };
            // Reserve time for queued peers. When everyone fits, allow the
            // rest of the round for a slow connection, headers and payload.
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                break;
            }
            let timeout = if tasks.len() + open.len() < PARALLEL {
                left
            } else {
                left.min(Duration::from_millis(650))
            };
            let keys = keys.clone();
            tasks.spawn(async move {
                let url = format!("https://{}{PATH}", to.address);
                let reply = client.post(url).json(&*keys).timeout(timeout).send().await.ok()?;
                if reply.status() != StatusCode::OK || reply.content_length() != Some(32) {
                    return None;
                }
                Some((to.name, reply.bytes().await.ok()?))
            });
        }
        let Ok(Some(ret)) = tokio::time::timeout_at(deadline, tasks.join_next()).await else {
            break;
        };
        if let Ok(Some((name, body))) = ret
            && body.as_ref() == wanted
        {
            missing.remove(&name);
        }
    }
    Ok(Json(missing))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::{
        self,
        pinned_peer::{at, node, shared_with},
    };
    use crate::pki;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn four_stalled_readbacks_leave_time_for_an_answering_peer() {
        let ca = pki::Ca::create().unwrap();
        let (a, z) = (node(&ca, "a"), node(&ca, "z"));
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = tcp.local_addr().unwrap().to_string();
        let listener = cluster::listen(tcp, pki::server_config(&z).unwrap()).unwrap();
        let who = at("a", "", Some(pki::print_of(&a.cert).unwrap()));
        let server = at("z", &addr, Some(pki::print_of(&z.cert).unwrap()));
        let remote = shared_with("readback-remote", z, &[who]).await;
        // The last peer is healthy but needs more than one queue slice.
        let app = cluster::node_router(remote.clone())
            .layer(axum::middleware::from_fn(
                async |request: axum::extract::Request, next: axum::middleware::Next| {
                    tokio::time::sleep(Duration::from_millis(850)).await;
                    next.run(request).await
                },
            ))
            .into_make_service_with_connect_info::<Peer>();
        let serving = tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        // A local listener with no accept loop holds connections until their timeouts.
        let slow = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let waiting = slow.local_addr().unwrap().to_string();
        let mut peers: Vec<_> = ["b", "c", "d", "e"]
            .into_iter()
            .map(|name| at(name, &waiting, Some(pki::print_of(&node(&ca, name).cert).unwrap())))
            .collect();
        peers.push(server);
        let shared = shared_with("readback-local", a, &peers).await;
        let requested = Records::from([("Identity/removed".into(), None)]);
        let result = check(State(shared.clone()), Extension(Caller::Admin), Json(requested)).await;
        serving.abort();
        shared.raft.shutdown().await.unwrap();
        remote.raft.shutdown().await.unwrap();
        let Ok(Json(missing)) = result else {
            panic!("confirmation failed")
        };
        assert_eq!(missing.into_iter().collect::<Vec<_>>(), ["b", "c", "d", "e"]);
    }
}
