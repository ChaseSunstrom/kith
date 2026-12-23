//! (T-1456) A follower that is up and behind, among three whole nodes of one process: their own stores,
//! certificates and routes. The leader's word still reaches it (it knows who leads), what the leader
//! logs does not. What it then decides from its old store, the leader decides again.

use crate::access::Caller;
use crate::api::{ApiError, applied};
use crate::cluster::pinned_peer::{at, node, shared_of};
use crate::cluster::{Cluster, Peer, listen, node_router};
use crate::{Shared, pki};
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use kith_api::Resource;
use kith_store::openraft::BasicNode;
use kith_store::{Command, NodeId};
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// One node: its state, and whether what the leader logs is held back from it.
pub struct Replica {
    pub shared: Arc<Shared>,
    pub held: Arc<AtomicBool>,
}

/// Raft's messages to a node whose `held` is set: the entries are left out of an append, so it hears the
/// leader and learns nothing, and the leader is told that the append failed; a snapshot fails.
async fn hold(State(held): State<Arc<AtomicBool>>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    if !held.load(Ordering::SeqCst) || !matches!(&path[..], "/v1/raft/append" | "/v1/raft/snapshot") {
        return next.run(request).await;
    }
    let behind = (StatusCode::SERVICE_UNAVAILABLE, "held back by the test").into_response();
    if path == "/v1/raft/snapshot" {
        return behind;
    }
    let (mut head, body) = request.into_parts();
    let mut append: Value = serde_json::from_slice(&to_bytes(body, 64 << 20).await.unwrap()).unwrap();
    let nothing_new = append["entries"].as_array().unwrap().is_empty();
    append["entries"] = json!([]);
    append["prev_log_id"] = Value::Null;
    append["leader_commit"] = Value::Null;
    head.headers.remove(axum::http::header::CONTENT_LENGTH);
    let said = next
        .run(Request::from_parts(head, Body::from(append.to_string())))
        .await;
    if nothing_new {
        return said;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    behind
}

/// Three voters named `TAG-x`, `TAG-y` and `TAG-z`, one of them leading.
pub async fn three(tag: &str) -> Vec<Replica> {
    three_with(tag, None, false).await
}

/// `me`'s certificate made again by `ca`, to end at `ends` after an hour of life.
pub fn ending(ca: &pki::Ca, me: &pki::Identity, ends: u64) -> String {
    let first = rustls::pki_types::CertificateDer::from_pem_slice(me.cert.as_bytes()).unwrap();
    let Some(pki::Subject::Node(name, key, born)) = pki::subject_of(&first) else {
        panic!("a node's certificate");
    };
    ca.renew_node(&name, born, &key, ends - 3600, Duration::from_secs(3600))
        .unwrap()
}

/// [`three`], with certificates that end at `ends` if it says so; with `issuer` the first holds the CA key,
/// without it no one does.
pub async fn three_with(tag: &str, ends: Option<u64>, issuer: bool) -> Vec<Replica> {
    let ca = pki::Ca::create().unwrap();
    let mut made = Vec::new();
    for name in ["x", "y", "z"] {
        let mut me = node(&ca, &format!("{tag}-{name}"));
        me.cert = ends.map_or(me.cert.clone(), |ends| ending(&ca, &me, ends));
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap().to_string();
        made.push((me, tcp, address));
    }
    let all: Vec<_> = made
        .iter()
        .map(|(me, _, address)| at(&me.name, address, Some(pki::print_of(&me.cert).unwrap())))
        .collect();
    let mut ca = issuer.then_some(ca);
    let holder = all[0].name.clone();
    let members: BTreeMap<_, _> = all
        .iter()
        .map(|node| (kith_store::node_id(&node.name), BasicNode::new(&node.address)))
        .collect();
    let mut replicas = Vec::new();
    for (me, tcp, _) in made {
        let shared = shared_of(&me.name, Cluster::new(me.clone(), ca.take()).unwrap(), &all).await;
        for node in &all {
            let status = json!({ "address": node.address, "state": "ready", "certificate": node.certificate,
                "ca": issuer && node.name == holder, "raftId": kith_store::node_id(&node.name).to_string() });
            let store = &mut shared.store.lock().unwrap().store;
            store.set_status(&format!("Node/{}", node.name), Some(status)).unwrap();
        }
        let held = Arc::new(AtomicBool::new(false));
        // (As `main` serves: refused in the handshake is who this node knows is gone, and whoever is out of
        // its time and does not stand here.)
        let asks = |judge: fn(&Shared, &rustls::pki_types::CertificateDer<'_>) -> bool| -> pki::Revoked {
            let knows = Arc::downgrade(&shared);
            Arc::new(move |cert| knows.upgrade().is_some_and(|shared| judge(&shared, cert)))
        };
        let (revoked, stands) = (asks(crate::cluster::revoked), asks(crate::cluster::known));
        let live = shared.cluster.as_ref().unwrap().live.clone();
        let serving = pki::served_late(&me.ca, live, Some(revoked), Some(stands)).unwrap();
        let listener = listen(tcp, serving).unwrap();
        let app = node_router(shared.clone()).layer(from_fn_with_state(held.clone(), hold));
        let app = app.into_make_service_with_connect_info::<Peer>();
        tokio::spawn(async move { drop(axum::serve(listener, app).await) });
        replicas.push(Replica { shared, held });
    }
    // (The node with the CA key leads itself from its start, as the one a cluster is started on: the others
    // are taken in, as a join does.)
    let first = &replicas[0].shared.raft;
    if !issuer {
        first.initialize(members).await.unwrap();
        return replicas;
    }
    let me = first.metrics().borrow().id;
    let leads = first.wait(Some(Duration::from_secs(30)));
    leads.current_leader(me, "leads itself").await.unwrap();
    for (id, node) in members.iter().filter(|(id, _)| **id != me) {
        first.add_learner(*id, node.clone(), true).await.unwrap();
    }
    let voters: std::collections::BTreeSet<_> = members.keys().copied().collect();
    first.change_membership(voters, false).await.unwrap();
    replicas
}

fn id(shared: &Shared) -> NodeId {
    shared.raft.metrics().borrow().id
}

/// Within a minute every one of `replicas` knows one leader: it, and the others.
pub async fn led(replicas: &[Replica]) -> (&Replica, Vec<&Replica>) {
    for _ in 0..600 {
        let said: Vec<_> = replicas
            .iter()
            .map(|replica| replica.shared.raft.metrics().borrow().current_leader)
            .collect();
        if let Some(leader) = said[0]
            && said.iter().all(|one| *one == Some(leader))
        {
            let (leads, follow): (Vec<_>, Vec<_>) = replicas.iter().partition(|one| id(&one.shared) == leader);
            return (leads[0], follow);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no leader that all three know within a minute");
}

pub fn has(replica: &Replica, key: &str) -> bool {
    replica.shared.store.lock().unwrap().store.get(key).is_some()
}

/// Within a minute `replica` has `key`, or no longer has it.
pub async fn comes(replica: &Replica, key: &str, there: bool) {
    for _ in 0..600 {
        if has(replica, key) == there {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{key} is there: {}, and was to be: {there}", !there);
}

fn resources(text: &str) -> Vec<Resource> {
    Resource::from_source(text)
        .unwrap()
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

pub fn map(name: &str) -> Vec<Resource> {
    resources(&format!(
        "apiVersion: kith.dev/v1\nkind: ConfigMap\nmetadata: {{name: {name}}}\nspec: {{data: {{}}}}\n"
    ))
}

#[tokio::test]
async fn a_follower_that_is_behind_has_its_answers_checked_by_the_leader() {
    let replicas = three("behind").await;
    let (leader, followers) = led(&replicas).await;
    let (behind, other) = (followers[0], followers[1]);
    let access = "apiVersion: kith.dev/v1\nkind: Identity\nmetadata: {name: alice}\nspec: {}\n---\n\
                  apiVersion: kith.dev/v1\nkind: Role\nmetadata: {name: maps}\n\
                  spec: {rules: [{kinds: [ConfigMap], verbs: [apply]}]}\n---\n\
                  apiVersion: kith.dev/v1\nkind: RoleBinding\nmetadata: {name: alice-writes}\n\
                  spec: {role: maps, subjects: [alice]}\n";
    let alice = Caller::Identity("alice".into());
    let made = [resources(access), map("old")].concat();
    let made = Command::Apply {
        resources: made,
        at: kith_api::store::now(),
    };
    leader.shared.write(made).await.unwrap();
    for replica in &replicas {
        comes(replica, "ConfigMap/default/old", true).await;
    }
    // While it keeps up, alice writes through it.
    assert!(applied(&behind.shared, &alice, map("before")).await.is_ok());

    // From here on it is behind: a delete and the end of alice's right reach the others only.
    behind.held.store(true, Ordering::SeqCst);
    for key in ["ConfigMap/default/old", "RoleBinding/alice-writes"] {
        leader.shared.write(Command::Delete { key: key.into() }).await.unwrap();
        comes(other, key, false).await;
        assert!(
            !has(leader, key) && has(behind, key),
            "{key}: the held node is not behind"
        );
    }
    // Its own store still lets her in; the leader, asked with her name, does not.
    match applied(&behind.shared, &alice, map("late")).await {
        Err(ApiError::Store(kith_api::store::Error::Invalid(why))) => assert!(why.contains("decided again"), "{why}"),
        Err(_) => panic!("refused, but not by the leader"),
        Ok(_) => panic!("a write of one whose right went was taken through a node that had not heard"),
    }
    assert!(replicas.iter().all(|replica| !has(replica, "ConfigMap/default/late")));

    // The admin's write through it is in the log at once, and is answered once this node has it too:
    // whoever wrote reads it back where it was written.
    let (shared, wrote) = (behind.shared.clone(), map("through"));
    let write = tokio::spawn(async move { applied(&shared, &Caller::Admin, wrote).await.is_ok() });
    comes(leader, "ConfigMap/default/through", true).await;
    comes(other, "ConfigMap/default/through", true).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!write.is_finished() && !has(behind, "ConfigMap/default/through"));
    behind.held.store(false, Ordering::SeqCst);
    assert!(
        write.await.unwrap(),
        "the write was not answered once the node had caught up"
    );
    assert!(has(behind, "ConfigMap/default/through"));

    // It has caught up with what went before, and says no to alice itself.
    assert!(!has(behind, "ConfigMap/default/old") && !has(behind, "RoleBinding/alice-writes"));
    let said = applied(&behind.shared, &alice, map("late")).await;
    assert!(matches!(said, Err(ApiError::Refused(_))));
}
