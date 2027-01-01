//! A node's certificate is made again before it ends. A node with a third of its certificate's
//! life over ([`crate::pki::renewal_due`]) asks a node that holds the CA key for a
//! new one, over the one it has (`POST /v1/renew-certificate`, members only), writes it down
//! and shows it from the next handshake on ([`crate::pki::Live`]): no restart. The new one is
//! for the same key and the same names, so everything the cluster keeps of the node's key (its
//! Node's `status.certificate`, join tokens, pins) still holds.
//!
//! The CA holder signs for the node that asks, never for one the request names (the key and the
//! birth index are the ones of the certificate on the link), only while its Node stands (the
//! link was refused before this otherwise), one a minute at most, and writes each in the audit
//! log.
//!
//! A certificate lasts days ([`crate::pki::NODE_LIFE`]), and one node of a cluster holds the CA key: so a
//! node that was off for weeks, a wrong clock, or a CA node that is gone for good would each end a
//! cluster if an ended certificate were nothing. It is not: it can still ask for the next one, and is good
//! wherever the store is current and has the node (`cluster::takes_late`). What the days end is a certificate
//! taken from a node that was then deleted, with whoever never hears of that.
//!
//! A kithd from before this refuses an ended certificate in the handshake, whoever's it is. So nobody has a
//! short one before every Node's kithd said that it knows them ([`life`], from the pings), and while one runs
//! that does not, they are made for ten years again.
//!
//! The CA's own certificate (twenty years) is not renewed here.

use crate::Shared;
use crate::cluster::Peer;
use crate::pki::{self, Subject};
use crate::workload_identity::{Unmade, due, holders, spend, walk};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

/// Where a node asks for its next certificate.
pub const PATH: &str = "/v1/renew-certificate";
/// How often a node looks at how long its certificate has left.
const ROUND: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 3600 });
/// And once it is out of its time.
const LATE_ROUND: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });
/// What the rate limit of [`due`] files a node's asking under.
const WHAT: &str = "node certificate";
const WHAT_SERVES: &str = "node certificate, a server's";
/// What a node keeps the certificate in that it shows who calls it ([`pki::Ca::serving_node`]).
const SERVES: &str = "serve.crt";

/// Which certificate is asked for.
#[derive(Default, serde::Deserialize)]
pub struct Which {
    /// The one to show as a server.
    #[serde(default)]
    serves: bool,
}

/// The CA holder (its Node's name) that last renewed one: asked first next time.
// ponytail: in memory: a restart asks the holders in the store's order once.
static ANSWERED: Mutex<Option<String>> = Mutex::new(None);

/// `POST /v1/renew-certificate` (members only), on the node that holds the CA key: the
/// certificate (PEM) of the node that asks, made again for its key for as long as [`life`] says.
pub async fn issue(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Query(which): Query<Which>,
) -> Response {
    let Some(Subject::Node(node, key, born)) = &peer.subject else {
        return (StatusCode::FORBIDDEN, "this is for the cluster's nodes").into_response();
    };
    let Some(ca) = shared.cluster.as_ref().and_then(|cluster| cluster.ca.as_ref()) else {
        return (StatusCode::CONFLICT, crate::cluster::CA_ELSEWHERE).into_response();
    };
    // (`members_only` let this link in, but `--admit-deleted-nodes` turns its check off: a
    // certificate is made only for a node whose Node this node's store has, whatever the flag.)
    let stands = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        crate::cluster::stands(&state.store, node, &pki::key_print(key))
    };
    if !stands {
        return (StatusCode::FORBIDDEN, "no Node of this name and key stands here").into_response();
    }
    // (Nor by a store that may have missed a delete: a node cut off with the CA key would go on making them for
    // a node the others threw out.)
    if !crate::cluster::current_itself(&shared) {
        let why = "this node is cut off from the store's majority: ask again once it is back";
        return (StatusCode::SERVICE_UNAVAILABLE, why).into_response();
    }
    let now = kith_api::store::now();
    let what = if which.serves { WHAT_SERVES } else { WHAT };
    if !due(node, what, now) {
        return (StatusCode::TOO_MANY_REQUESTS, "one certificate a minute for one node").into_response();
    }
    let who = crate::access::Caller::Node(node.clone());
    let target = vec![format!("Node/{node}")];
    let made = match which.serves {
        true => ca.serving_node(node, *born, key, now),
        false => ca.renew_node(node, *born, key, now, life(&shared, now, node)),
    };
    match made {
        Ok(cert) => {
            spend(node, what, now);
            shared.audit.record(&who, "renew-certificate", target, Ok(()));
            cert.into_response()
        }
        Err(why) => {
            shared.audit.record(&who, "renew-certificate", target, Err(why.clone()));
            (StatusCode::FORBIDDEN, why).into_response()
        }
    }
}

/// What a round of [`renew_if_due`] did.
#[derive(Debug, PartialEq)]
pub enum Renewed {
    /// Less than a third of its life is over (or it says none), or what was sent changes nothing.
    NotYet,
    /// Shown from now on, and written down.
    Done,
}

/// Whether a certificate that this node would sign for itself, good for `life` from `now`, is worse than the one
/// it has, which ends at `to`: over already by the newest time `seen` in the store, and before that one. Then
/// this clock is wrong (it says 1970, say), or a write's was.
///
/// Asked only of a node that signs for itself. (Elsewhere the signer's clock says when the new one begins, and
/// one that has not begun is not taken, [`in_time`]. A write may be dated years ahead, by a node whose clock is
/// wrong or that is taken: that must not keep every node at ten years.)
fn clock_behind(to: u64, now: u64, life: Duration, seen: u64) -> bool {
    let ends = now + life.as_secs();
    ends <= seen && ends <= to
}

/// Whether a certificate this node was sent is good at `now`. One that has not begun (the CA node's clock is
/// ahead) or is over (it is behind) would be refused by whoever it is shown to: the old one stays, and the next
/// is asked for at the next round.
fn in_time(begins: u64, ends: u64, now: u64) -> Result<(), String> {
    if begins > now {
        return Err("the certificate it was sent is not valid yet: this node's clock is behind its signer's".into());
    }
    match ends > now {
        true => Ok(()),
        false => Err("the certificate it was sent is over already: its signer's clock is behind this node's".into()),
    }
}

/// Make the certificate `live` shows again, if a third of its life is over at `now`
/// (seconds since 1970): `ask` gives the new one (PEM). The new one is checked to be for the key
/// held and is written to `node.crt` in `dir` before it is shown, so a failure at any step
/// leaves the old one shown and written, and a restart reads the one that was shown. `seen` is, where this
/// node signs for itself, the newest time in the store ([`clock_behind`]); 0 elsewhere.
pub async fn renew_if_due<F, Fut>(live: &pki::Live, dir: &Path, now: u64, seen: u64, ask: F) -> Result<Renewed, String>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<String, String>>,
{
    let shown = live.current();
    let ends = shown.cert.first().and_then(|cert| pki::validity(cert));
    let Some((from, to)) = ends else {
        return Ok(Renewed::NotYet);
    };
    if clock_behind(to, now, pki::NODE_LIFE, seen) || !pki::renewal_due(from, to, now) {
        return Ok(Renewed::NotYet);
    }
    let pem = ask().await?;
    let new = live.parse(&pem)?;
    let Some((begins, ends)) = new.cert.first().and_then(|cert| pki::validity(cert)) else {
        return Err("the certificate it was sent has no dates".into());
    };
    // (Only one that ends later: a CA holder that answers with an older one does no harm. But one of ten
    // years goes for one of days, and stays where the holder is a kithd that still makes those.)
    match (pki::long(to, now), pki::long(ends, now)) {
        (true, true) => return Ok(Renewed::NotYet),
        (true, false) if ends > now => {}
        _ if ends <= to => return Err("the certificate it was sent does not end later than this one".into()),
        _ => {}
    }
    in_time(begins, ends, now)?;
    pki::write_whole(&dir.join("node.crt"), pem.as_bytes()).map_err(|e| format!("{}: {e}", dir.display()))?;
    live.show(new);
    Ok(Renewed::Done)
}

/// Ask the node that holds the CA key (this one, if it does) for this node's certificate.
async fn ask(shared: &Shared, now: u64, serves: bool) -> Result<String, String> {
    let cluster = shared.cluster.as_ref().ok_or("this kithd is not part of a cluster")?;
    let shown = cluster.live.current();
    if let Some(ca) = &cluster.ca {
        // (Its own: no one else signs for it, and the CA key is here.)
        let der = shown.cert.first().ok_or("no certificate")?;
        let Some(Subject::Node(name, key, born)) = pki::subject_of(der) else {
            return Err("this node's certificate is not a node's".into());
        };
        return match serves {
            true => ca.serving_node(&name, born, &key, now),
            false => ca.renew_node(&name, born, &key, now, life(shared, now, &name)),
        };
    }
    let holders = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        holders(&state.store)
    };
    let failed = |why: String| Unmade::Failed(why);
    let heard = walk(holders, &ANSWERED, |holder| async move {
        let client = cluster.to(&holder).map_err(failed)?;
        let url = format!("https://{}{PATH}?serves={serves}", holder.address);
        let sent = client.post(url).timeout(Duration::from_secs(10)).send();
        let answer = sent.await.map_err(|e| failed(format!("asking {}: {e}", holder.name)))?;
        let status = answer.status();
        let text = answer.text().await;
        let text = text.map_err(|e| failed(format!("reading {}: {e}", holder.name)))?;
        match status {
            StatusCode::OK => Ok(text),
            StatusCode::FORBIDDEN => Err(Unmade::Refused(text)),
            _ => Err(failed(format!("{} said {status}: {text}", holder.name))),
        }
    })
    .await;
    heard
        .map(|(pem, _)| pem)
        .map_err(|(Unmade::Refused(why) | Unmade::Failed(why))| why)
}

/// What the kithds of the cluster's nodes say of short certificates, to this node, since it started.
#[derive(Debug, PartialEq)]
pub enum Known {
    /// Every one knows them.
    All,
    /// This node has not been heard, and none that was knows none.
    Unheard(String),
    /// This one runs a kithd from before them.
    Older(String),
}

/// Asked of every Node of the store that has joined, but this node's own.
pub fn known(shared: &Shared) -> Known {
    known_but(shared, shared.members.me())
}

/// [`known`], without asking what the Node `but` says.
fn known_but(shared: &Shared, but: &str) -> Known {
    let nodes: Vec<String> = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let joined = |node: &&kith_api::Resource| node.status.as_ref().is_some_and(|s| s["raftId"].is_string());
        let nodes = state.store.list(Some("Node")).filter(joined);
        nodes.map(|node| node.metadata.name.clone()).collect()
    };
    let me = shared.members.me();
    // (A store without this node's own Node is not filled yet: it says nothing of the others.)
    if !nodes.iter().any(|name| name == me) {
        return Known::Unheard(me.to_string());
    }
    let mut known = Known::All;
    for name in nodes.into_iter().filter(|name| name != me && name != but) {
        match shared.members.ends_of(&name) {
            Some(Some(_)) => {}
            Some(None) => return Known::Older(name),
            None => known = Known::Unheard(name),
        }
    }
    known
}

/// How long the certificate this node signs now for the node `asks` is to last: days once every node knows short
/// ones, years while one does not. While one was not heard (it is off), as it was: this node's own certificate
/// says that. What `asks` itself says is left out: it is the others that would refuse an ended one, and a taken
/// node would get itself one of ten years by saying that it knows none.
fn life(shared: &Shared, now: u64, asks: &str) -> Duration {
    let short = || {
        let cluster = shared.cluster.as_ref();
        let ends = cluster.and_then(|cluster| pki::validity(cluster.live.current().cert.first()?));
        ends.is_some_and(|(_, to)| !pki::long(to, now))
    };
    match known_but(shared, asks) {
        Known::All => pki::NODE_LIFE,
        Known::Unheard(_) if short() => pki::NODE_LIFE,
        Known::Unheard(_) | Known::Older(_) => pki::FIRST_LIFE,
    }
}

/// What `kith node status` says of the certificates: when each node's ends, as it said itself, and whether it
/// is `overdue` (half of its days are over, and the next was asked for after a third); who makes them
/// (`by`); and what keeps them, or this node's own, at ten years, if anything does (`waits`).
pub fn shown(shared: &Shared, now: u64) -> serde_json::Value {
    let Some(cluster) = &shared.cluster else {
        return serde_json::Value::Null;
    };
    let me = shared.members.me();
    let mine = cluster.live.current().cert.first().and_then(|cert| pki::validity(cert));
    let mine = mine.map(|(_, to)| to);
    let (names, by, seen) = {
        let state = shared.store.lock().expect("a handler panicked holding the store");
        let names: Vec<String> = state
            .store
            .list(Some("Node"))
            .map(|node| node.metadata.name.clone())
            .collect();
        let by: Vec<String> = holders(&state.store).into_iter().map(|holder| holder.name).collect();
        let seen = cluster.ca.as_ref().map_or(0, |_| newest(&state.store));
        (names, by, seen)
    };
    let ends = |name: &String| match name == me {
        true => mine,
        false => shared.members.ends_of(name)?,
    };
    let nodes: Vec<_> = names
        .iter()
        .filter_map(|name| Some((name, ends(name)?)))
        .map(|(name, ends)| {
            let overdue = ends.saturating_sub(now) * 2 < pki::NODE_LIFE.as_secs();
            serde_json::json!({ "node": name, "left": ends as i64 - now as i64, "overdue": overdue })
        })
        .collect();
    let waits = match known(shared) {
        Known::Older(name) => Some(format!("node {name} runs a kithd that knows no short ones")),
        Known::Unheard(name) if mine.is_some_and(|to| pki::long(to, now)) => {
            Some(format!("node {name} was not heard since this kithd started"))
        }
        // (It makes the others' by the same clock, and they look at the dates of what they are sent.)
        _ if mine.is_some_and(|to| pki::long(to, now) && clock_behind(to, now, pki::NODE_LIFE, seen)) => Some(format!(
            "this node makes them, and a write in the store is dated {} hours after this node's clock: one of the \
             two is wrong",
            (seen - now) / 3600
        )),
        _ => None,
    };
    // (How long this node still shows people's clients one that they take.)
    let ends = |shown: Arc<rustls::sign::CertifiedKey>| pki::validity(shown.cert.first()?).map(|(_, to)| to);
    let people = cluster.live.serves().and_then(ends).max(mine);
    let people = people.map(|to| to as i64 - now as i64);
    serde_json::json!({ "nodes": nodes, "by": by, "waits": waits, "people": people })
}

/// The newest time a change in `store` has.
fn newest(store: &kith_api::store::Store) -> u64 {
    let last = |one: &kith_api::Resource| Some(store.history(&one.key()).ok()?.last()?.at);
    store.list(None).filter_map(last).max().unwrap_or(0)
}

/// The certificate this node shows who calls it, asked for (`ask`) once it has none for that, or one as old as
/// a short one is when its next is asked for: so what is left of it is always nearly all of its days, until
/// nobody makes them any more. And where the one it has was made by a clock that was ahead: people's clients
/// refuse it until it begins. `seen` as in [`renew_if_due`].
async fn serve_if_due<F, Fut>(live: &pki::Live, dir: &Path, now: u64, seen: u64, ask: F) -> Result<(), String>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<String, String>>,
{
    let day = Duration::from_secs(24 * 3600);
    let young = (pki::SERVES_LIFE - pki::NODE_LIFE / 3).as_secs()..=(pki::SERVES_LIFE + day).as_secs();
    let dates = live.serves().and_then(|shown| pki::validity(shown.cert.first()?));
    if dates.is_some_and(|(from, to)| from <= now && young.contains(&to.saturating_sub(now))) {
        return Ok(());
    }
    let ends = pki::validity(live.answers(now).cert.first().ok_or("no certificate")?).map(|(_, to)| to);
    if ends.is_some_and(|to| clock_behind(to, now, pki::SERVES_LIFE, seen)) {
        return Ok(());
    }
    let pem = ask().await?;
    let dates = live.parse(&pem)?.cert.first().and_then(|cert| pki::validity(cert));
    let (begins, ends) = dates.ok_or("the certificate it was sent has no dates")?;
    in_time(begins, ends, now)?;
    pki::write_whole(&dir.join(SERVES), pem.as_bytes()).map_err(|e| format!("{}: {e}", dir.display()))?;
    live.serve(&pem)
}

/// How long to leave what was left for `last` the time before (none: this is the first): `first`, then twice as long
/// each time, and at most `most`.
pub(crate) fn pause_after(last: Option<Duration>, first: Duration, most: Duration) -> Duration {
    last.map_or(first, |last| (last * 2).min(most))
}

/// Once an hour (and at the start), make this node's certificate again if it is due; every minute
/// once it is out of its time.
pub async fn run(shared: Arc<Shared>, dir: std::path::PathBuf, mut stopping: watch::Receiver<bool>) {
    let Some(cluster) = shared.cluster.as_ref() else {
        return;
    };
    // (One it cannot read or that is another key's is asked for again.)
    if let Ok(pem) = std::fs::read_to_string(dir.join(SERVES)) {
        let _ = cluster.live.serve(&pem);
    }
    let mut said = None;
    // (When the node with the CA key last answered this one with one of ten years, and how long to leave it at
    // that: a minute, and twice as long each time.)
    let mut answered: Option<(tokio::time::Instant, Duration)> = None;
    loop {
        let now = kith_api::store::now();
        let seen = match cluster.ca {
            Some(_) => newest(&shared.store.lock().expect("a handler panicked holding the store").store),
            None => 0,
        };
        // (One of ten years stays, and nobody is asked, while a node is known that knows no short ones: looked
        // for again soon, as the others are heard within seconds of a start. Where one was not heard it is for
        // the node with the CA key to say: it may have heard it, or has a short one itself. And it may not have
        // heard one that this node has. Asked again later and later then, each hour in the end.)
        let ends = cluster.live.current().cert.first().and_then(|cert| pki::validity(cert));
        let ten = ends.is_some_and(|(_, to)| pki::long(to, now));
        let asked = answered.is_some_and(|(at, pause)| at.elapsed() < pause);
        let waits = ten
            && match known(&shared) {
                Known::All => asked,
                Known::Older(_) => true,
                Known::Unheard(_) => cluster.ca.is_some() || asked,
            };
        let done = match waits {
            true => Ok(Renewed::NotYet),
            // (First the one people see: the short one is never all this node has to show them.)
            false => match serve_if_due(&cluster.live, &dir, now, seen, || ask(&shared, now, true)).await {
                Ok(()) => renew_if_due(&cluster.live, &dir, now, seen, || ask(&shared, now, false)).await,
                Err(why) if cluster.live.serves().is_none() => Err(why),
                // (It has one: the short one is asked for all the same.)
                Err(_) => renew_if_due(&cluster.live, &dir, now, seen, || ask(&shared, now, false)).await,
            },
        };
        let shown = cluster.live.current();
        let ends = shown.cert.first().and_then(|cert| pki::validity(cert));
        let late = ends.is_some_and(|(from, to)| now < from || now > to);
        // (A node that has just joined has no store yet, and knows no node to ask: not an hour later.)
        let soon = late || ten || done.is_err();
        if ten && !waits && done == Ok(Renewed::NotYet) {
            answered = Some((
                tokio::time::Instant::now(),
                pause_after(answered.map(|(_, pause)| pause), LATE_ROUND, ROUND),
            ));
        }
        match done {
            Ok(Renewed::Done) => {
                said = None;
                eprintln!("kithd: this node's certificate was made again");
            }
            Ok(Renewed::NotYet) => {}
            // (Once for each reason: a late one asks every minute.)
            Err(why) if said.as_ref() == Some(&why) => {}
            Err(why) => {
                let so = match late {
                    true => " (it is out of its time: the other nodes take it while the cluster has a majority)",
                    false => "",
                };
                eprintln!("kithd: this node's certificate is not made again yet{so}: {why}");
                said = Some(why);
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(if soon { LATE_ROUND } else { ROUND }) => {}
            _ = stopping.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::{Ca, Identity};

    /// A node `b` whose certificate ends `left` seconds after `now` (the test's own, so a second that
    /// ticks between the two reads cannot move it), from an hour before, in a directory.
    fn node(ca: &Ca, now: u64, left: u64) -> (Identity, Vec<u8>, crate::scratch::Scratch) {
        let (cert, key) = ca.issue("b").unwrap();
        let der = rustls::pki_types::CertificateDer::from_pem_slice(cert.as_bytes()).unwrap();
        let Some(Subject::Node(_, public, _)) = pki::subject_of(&der) else {
            panic!("a node's certificate");
        };
        // (It begins that much before it is made, `pki::early`.)
        let all = 3600 + left;
        let early = (all / 11).min(3600);
        let life = Duration::from_secs(all - early);
        let short = ca.renew_node("b", None, &public, now - 3600 + early, life).unwrap();
        let dir = crate::scratch::Scratch::new(&format!("kith-renew-{left}"));
        pki::write_whole(&dir.join("node.crt"), short.as_bytes()).unwrap();
        let me = Identity {
            name: "b".into(),
            ca: ca.cert.clone(),
            cert: short,
            key,
        };
        (me, public, dir)
    }

    use rustls::pki_types::pem::PemObject;

    #[tokio::test]
    async fn a_certificate_with_under_a_third_left_is_made_again_and_kept() {
        let ca = Ca::create().unwrap();
        let now = kith_api::store::now();
        // Ten minutes left of the hour and ten minutes, with a third of that gone.
        let (me, public, dir) = node(&ca, now, 600);
        let live = pki::Live::new(&me).unwrap();
        let ends = |live: &pki::Live| pki::validity(&live.current().cert[0]).unwrap().1;
        assert_eq!(ends(&live), now + 600);

        // Less than a third of its life over: nothing is asked.
        let (young, _, early) = node(&ca, now, 9000);
        let fresh = pki::Live::new(&young).unwrap();
        let asked = renew_if_due(&fresh, &early, now, now, || async { panic!("asked too early") }).await;
        assert_eq!(asked, Ok(Renewed::NotYet));

        // A holder that fails, or sends what it should not: the old one stays, shown and written.
        let old = std::fs::read_to_string(dir.join("node.crt")).unwrap();
        let failing = renew_if_due(&live, &dir, now, now, || async { Err("down".to_string()) }).await;
        assert_eq!(failing, Err("down".to_string()));
        let other = ca.issue("b").unwrap().0;
        let wrong = renew_if_due(&live, &dir, now, now, || async { Ok(other) }).await;
        assert!(wrong.is_err());
        let same = renew_if_due(&live, &dir, now, now, || async { Ok(old.clone()) }).await;
        assert!(same.is_err(), "one that does not end later is not taken");
        assert_eq!(ends(&live), now + 600);
        assert_eq!(std::fs::read_to_string(dir.join("node.crt")).unwrap(), old);

        // Made again: shown at once, written down, for the same key.
        let signing = ca.renew_node("b", None, &public, now, pki::NODE_LIFE).unwrap();
        let done = renew_if_due(&live, &dir, now, now, || async { Ok(signing.clone()) }).await;
        assert_eq!(done, Ok(Renewed::Done));
        assert_eq!(ends(&live), now + pki::NODE_LIFE.as_secs());
        assert_eq!(std::fs::read_to_string(dir.join("node.crt")).unwrap(), signing);
        // (A second round has nothing to do.)
        let again = renew_if_due(&live, &dir, now, now, || async { panic!("asked again") }).await;
        assert_eq!(again, Ok(Renewed::NotYet));
    }

    /// A certificate that begins after this node's now (its signer's clock is ahead) is not taken:
    /// the old one stays shown and written, and the next round asks again.
    #[tokio::test]
    async fn a_certificate_that_is_not_valid_yet_is_not_taken() {
        let ca = Ca::create().unwrap();
        let now = kith_api::store::now();
        let (me, public, dir) = node(&ca, now, 500);
        let live = pki::Live::new(&me).unwrap();
        let old = std::fs::read_to_string(dir.join("node.crt")).unwrap();
        // (Made as of two hours from now: it begins in one.)
        let ahead = ca.renew_node("b", None, &public, now + 7200, pki::NODE_LIFE).unwrap();
        let taken = renew_if_due(&live, &dir, now, now, || async { Ok(ahead) }).await;
        assert!(taken.unwrap_err().contains("not valid yet"));
        assert_eq!(pki::validity(&live.current().cert[0]).unwrap().1, now + 500);
        assert_eq!(std::fs::read_to_string(dir.join("node.crt")).unwrap(), old);
        // One that begins an hour before its signer's clock, as `renew_node` makes them, is taken at once.
        let fresh = ca.renew_node("b", None, &public, now, pki::NODE_LIFE).unwrap();
        let taken = renew_if_due(&live, &dir, now, now, || async { Ok(fresh) }).await;
        assert_eq!(taken, Ok(Renewed::Done));
    }

    /// The CA node answers a node that asks as itself and stands in its store, once a minute, and
    /// no other: a deleted node's certificate (whatever `--admit-deleted-nodes` lets in), one for
    /// another key than the Node names, an Identity's, and a node with no CA key get none.
    #[tokio::test]
    async fn the_ca_node_makes_one_for_the_node_that_asks_and_stands_and_no_other() {
        use crate::cluster::pinned_peer::{at, node, shared_of, shared_with};
        use crate::cluster::{Cluster, Peer};
        use rustls::pki_types::pem::PemObject;
        let ca = Ca::create().unwrap();
        let alpha = node(&ca, "renew-alpha");
        let (standing, replaced, gone) = (
            ca.issue("renew-b").unwrap().0,
            ca.issue("renew-c").unwrap().0,
            ca.issue("renew-gone").unwrap().0,
        );
        let user = ca.issue_user("renew-alice").unwrap().0;
        let rejoined = ca.issue("renew-c").unwrap().0;
        let print = |pem: &str| Some(pki::print_of(pem).unwrap());
        let nodes = [
            at("renew-alpha", "127.0.0.1:1", print(&alpha.cert)),
            at("renew-b", "127.0.0.1:2", print(&standing)),
            at("renew-c", "127.0.0.1:3", print(&rejoined)),
        ];
        let without = node(&ca, "renew-alpha");
        let shared = shared_of("renew-issue", Cluster::new(alpha, Some(ca)).unwrap(), &nodes).await;
        let ask_for = |shared: &Arc<Shared>, pem: Option<&str>, serves: bool| {
            let subject = pem.and_then(|pem| {
                pki::subject_of(&rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes()).unwrap())
            });
            let peer = Peer {
                comparison: None,
                addr: "127.0.0.1:9".parse().unwrap(),
                subject,
            };
            let shared = shared.clone();
            async move {
                let answer = issue(State(shared), ConnectInfo(peer), Query(Which { serves })).await;
                let status = answer.status();
                let body = axum::body::to_bytes(answer.into_body(), 1 << 20).await.unwrap();
                (status, String::from_utf8(body.to_vec()).unwrap())
            }
        };
        let ask = |shared: &Arc<Shared>, pem: Option<&str>| ask_for(shared, pem, false);
        // The one to show as a server: to the same node alone, for the name and key of the link and no other's;
        // a deleted node, one whose Node names another key, a person and a guest get none.
        for nobody in [None, Some(&user[..]), Some(&gone[..]), Some(&replaced[..])] {
            assert_eq!(ask_for(&shared, nobody, true).await.0, StatusCode::FORBIDDEN);
        }
        // (Nor while this node may have missed that a node was deleted.)
        shared.lost_majority.store(true, std::sync::atomic::Ordering::SeqCst);
        for serves in [true, false] {
            let refused = ask_for(&shared, Some(&standing), serves).await.0;
            assert_eq!(refused, StatusCode::SERVICE_UNAVAILABLE);
        }
        shared.lost_majority.store(false, std::sync::atomic::Ordering::SeqCst);
        let (status, pem) = ask_for(&shared, Some(&standing), true).await;
        assert_eq!(status, StatusCode::OK, "{pem}");
        let read = |pem: &str| rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        assert_eq!(pki::subject_of(&read(&pem)), pki::subject_of(&read(&standing)));
        let left = pki::validity(&read(&pem)).unwrap().1 - kith_api::store::now();
        assert!(left.abs_diff(pki::SERVES_LIFE.as_secs()) < 100, "{left}");
        assert_eq!(
            ask_for(&shared, Some(&standing), true).await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(ask(&shared, None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&shared, Some(&user)).await.0, StatusCode::FORBIDDEN);
        // A certificate whose Node is gone, or names another key now.
        assert_eq!(ask(&shared, Some(&gone)).await.0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&shared, Some(&replaced)).await.0, StatusCode::FORBIDDEN);
        // The standing one: a certificate for its key that ends later, and one a minute.
        let (status, pem) = ask(&shared, Some(&standing)).await;
        assert_eq!(status, StatusCode::OK, "{pem}");
        let der = rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        assert_eq!(pki::print_of(&pem), pki::print_of(&standing));
        let now = kith_api::store::now();
        assert!(pki::validity(&der).unwrap().1 > now + pki::NODE_LIFE.as_secs() - 100);
        assert_eq!(ask(&shared, Some(&standing)).await.0, StatusCode::TOO_MANY_REQUESTS);
        // A node that holds no CA key sends the asker elsewhere.
        let elsewhere = shared_with("renew-no-ca", without, &nodes).await;
        let (status, said) = ask(&elsewhere, Some(&standing)).await;
        assert_eq!(
            (status, said.as_str()),
            (StatusCode::CONFLICT, crate::cluster::CA_ELSEWHERE)
        );
    }

    /// A certificate of ten years, as every node has that was there before, is changed for one of days at
    /// the first look, though that ends earlier; a holder that still makes them of ten years changes
    /// nothing and is no error; and a clock that is behind changes nothing.
    #[tokio::test]
    async fn late_one_of_ten_years_is_changed_for_one_of_days() {
        let ca = Ca::create().unwrap();
        let now = kith_api::store::now();
        let year = 365 * 24 * 3600;
        let (me, public, dir) = node(&ca, now, 10 * year);
        let live = pki::Live::new(&me).unwrap();
        let ends = |live: &pki::Live| pki::validity(&live.current().cert[0]).unwrap().1;
        let made = |at, life| ca.renew_node("b", None, &public, at, life);
        let ten = Duration::from_secs(10 * year);
        let kept = renew_if_due(&live, &dir, now, now, || async { made(now, ten) }).await;
        assert_eq!((kept, ends(&live)), (Ok(Renewed::NotYet), now + 10 * year));
        // This clock three years behind what the store has seen: nothing is asked.
        let behind = now - 3 * year;
        let kept = renew_if_due(&live, &dir, behind, now, || async { panic!("asked by a wrong clock") }).await;
        assert_eq!(kept, Ok(Renewed::NotYet));
        // The holder's clock is behind: one that is over already is not taken for it.
        let over = renew_if_due(&live, &dir, now, now, || async { made(behind, pki::NODE_LIFE) }).await;
        assert!(over.is_err() && ends(&live) == now + 10 * year);
        let done = renew_if_due(&live, &dir, now, now, || async { made(now, pki::NODE_LIFE) }).await;
        assert_eq!((done, ends(&live)), (Ok(Renewed::Done), now + pki::NODE_LIFE.as_secs()));
        // A store a wrong clock wrote years ahead into does not keep one from being made again.
        let ended = now + 20 * 24 * 3600;
        let again = renew_if_due(&live, &dir, ended, ended + 3 * year, || async {
            made(ended, pki::NODE_LIFE)
        })
        .await;
        assert_eq!(again, Ok(Renewed::Done));
    }

    /// The one people are shown: none is taken that has not begun or is over, and one held that a clock that was
    /// ahead made is asked for again at once. Until then what is shown is one in its time.
    #[tokio::test]
    async fn late_the_one_for_people_is_looked_at_for_its_dates() {
        let ca = Ca::create().unwrap();
        let (now, day) = (kith_api::store::now(), 24 * 3600);
        let year = 365 * day;
        let (me, public, dir) = node(&ca, now, 9 * day);
        let live = pki::Live::new(&me).unwrap();
        let made = |at| ca.serving_node("b", None, &public, at);
        let held = |live: &pki::Live| pki::validity(&live.serves()?.cert[0]).map(|(_, to)| to);
        let shown = |live: &pki::Live| pki::validity(&live.answers(now).cert[0]).unwrap().1;
        for at in [now + year, now - 2 * year] {
            assert!(serve_if_due(&live, &dir, now, 0, || async { made(at) }).await.is_err());
            assert_eq!((held(&live), dir.join(SERVES).exists()), (None, false));
        }
        // (As one before this did.)
        live.serve(&made(now + year).unwrap()).unwrap();
        assert_eq!(shown(&live), now + 9 * day, "shown before it begins");
        // (On the signer itself too, whose own writes that clock dated a year ahead.)
        serve_if_due(&live, &dir, now, now + year, || async { made(now) })
            .await
            .unwrap();
        let good = now + pki::SERVES_LIFE.as_secs();
        assert_eq!((held(&live), shown(&live)), (Some(good), good));
        // Four days on it is young enough, five and an hour on it is not.
        let nobody = || async { panic!("asked for one that is young") };
        serve_if_due(&live, &dir, now + 4 * day, 0, nobody).await.unwrap();
        let later = now + 5 * day + 3600;
        serve_if_due(&live, &dir, later, 0, || async { made(later) })
            .await
            .unwrap();
        assert_eq!(held(&live), Some(later + pki::SERVES_LIFE.as_secs()));
    }

    /// Asked again and again by a node that it gives one of ten years, the signer writes a line in its audit log each
    /// time: not one a minute for as long as a node is off.
    #[test]
    fn late_a_node_that_is_given_ten_years_asks_less_and_less_often() {
        let minutes = |n: u64| Duration::from_secs(60 * n);
        let mut pauses = vec![pause_after(None, minutes(1), minutes(60))];
        for _ in 0..7 {
            pauses.push(pause_after(pauses.last().copied(), minutes(1), minutes(60)));
        }
        assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 60, 60].map(minutes));
    }

    /// The signer's clock says 1970, or 2000 (a flat battery), its short certificate has ended and the one it shows
    /// people is good, or it has none yet: it signs itself nothing until it knows the time.
    #[tokio::test]
    async fn late_a_signer_whose_clock_was_never_set_signs_itself_nothing() {
        let ca = Ca::create().unwrap();
        let (now, day) = (kith_api::store::now(), 24 * 3600);
        let (mut me, public, dir) = node(&ca, now, 600);
        me.cert = crate::lagging::ending(&ca, &me, now - 5 * day);
        for unset in [1000, 946_684_800] {
            let live = pki::Live::new(&me).unwrap();
            for good in [false, true] {
                if good {
                    let serving = ca.serving_node("b", None, &public, now).unwrap();
                    live.serve(&serving).unwrap();
                }
                let nobody = || async { panic!("signed by a clock that says {unset}") };
                assert_eq!(renew_if_due(&live, &dir, unset, now, nobody).await, Ok(Renewed::NotYet));
                let nobody = || async { panic!("signed by a clock that says {unset}") };
                assert_eq!(serve_if_due(&live, &dir, unset, now, nobody).await, Ok(()));
            }
        }
    }

    /// A follower whose certificate has ended sends a write to a leader that is not current for a moment (just
    /// elected, or its majority just gone): it is asked again, and taken once the leader is.
    #[tokio::test]
    async fn late_a_write_waits_for_a_leader_that_is_not_current_for_a_moment() {
        use crate::lagging::{led, map, three_with};
        let now = kith_api::store::now();
        let replicas = three_with("moment", Some(now - 21 * 24 * 3600), false).await;
        let (leader, followers) = led(&replicas).await;
        let lost = |lost| {
            let flag = &leader.shared.lost_majority;
            flag.store(lost, std::sync::atomic::Ordering::SeqCst);
        };
        lost(true);
        let admin = crate::access::Caller::Admin;
        let write = crate::api::applied(&followers[0].shared, &admin, map("asked-again"));
        let back = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            lost(false);
        };
        let (written, ()) = tokio::join!(write, back);
        assert!(written.is_ok(), "the write was lost");
    }

    /// A write dated years ahead (by a clock that was wrong, or a taken node) keeps nobody at ten years but the
    /// node that signs for itself, which says so.
    #[tokio::test]
    async fn late_a_write_dated_years_ahead_keeps_no_node_but_the_signer_at_ten_years() {
        use crate::lagging::{comes, led, map, three_with};
        let now = kith_api::store::now();
        let replicas = three_with("dated", None, true).await;
        led(&replicas).await;
        let ahead = kith_store::Command::Apply {
            resources: map("years-ahead"),
            at: now + 3 * 365 * 24 * 3600,
        };
        replicas[0].shared.write(ahead).await.unwrap();
        for replica in &replicas {
            comes(replica, "ConfigMap/default/years-ahead", true).await;
        }
        let (stop, stopping) = watch::channel(false);
        let mut dirs = Vec::new();
        for replica in &replicas {
            let dir = crate::scratch::Scratch::new(&format!("kith-dated-{}", replica.shared.members.me()));
            tokio::spawn(crate::members::run(replica.shared.clone(), stopping.clone()));
            dirs.push(dir);
        }
        // (Asked before all were heard, the signer answers with one of ten years, and again a minute later.)
        for _ in 0..300 {
            if replicas.iter().all(|replica| known(&replica.shared) == Known::All) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for (replica, dir) in replicas.iter().zip(&dirs) {
            tokio::spawn(run(replica.shared.clone(), dir.to_path_buf(), stopping.clone()));
        }
        let ten = |shared: &Arc<Shared>| {
            let shown = shared.cluster.as_ref().unwrap().live.current();
            pki::long(pki::validity(&shown.cert[0]).unwrap().1, now)
        };
        for _ in 0..300 {
            if !ten(&replicas[1].shared) && !ten(&replicas[2].shared) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let which: Vec<_> = replicas.iter().map(|replica| ten(&replica.shared)).collect();
        assert_eq!(which, [true, false, false]);
        let said = shown(&replicas[0].shared, now)["waits"].to_string();
        assert!(said.contains("one of the two is wrong"), "{said}");
        assert!(shown(&replicas[1].shared, now)["waits"].is_null());
        drop(stop);
    }

    /// A node with a certificate of ten years (it has just joined) and one that is off: the signer has a short
    /// one, so every node knew them once, and the new node has only to ask.
    #[tokio::test]
    async fn late_one_that_joins_while_another_is_off_gets_a_short_one() {
        use crate::lagging::{led, three_with};
        let now = kith_api::store::now();
        let replicas = three_with("joins", Some(now + 14 * 24 * 3600), true).await;
        led(&replicas).await;
        let (signer, new) = (&replicas[0].shared, &replicas[1].shared);
        let off = replicas[2].shared.members.me().to_string();
        for shared in [signer, new] {
            let key = format!("Node/{off}");
            let store = &mut shared.store.lock().unwrap().store;
            let mut status = store.get(&key).unwrap().status.clone().unwrap();
            status["address"] = "127.0.0.1:1".into();
            store.set_status(&key, Some(status)).unwrap();
        }
        let live = &new.cluster.as_ref().unwrap().live;
        let ends = || pki::validity(&live.current().cert[0]).unwrap().1;
        let Some(Subject::Node(name, key, born)) = pki::subject_of(&live.current().cert[0]) else {
            panic!("a node's certificate");
        };
        let ca = signer.cluster.as_ref().unwrap().ca.as_ref().unwrap();
        live.swap(&ca.renew_node(&name, born, &key, now, pki::FIRST_LIFE).unwrap())
            .unwrap();
        assert!(pki::long(ends(), now));
        let (stop, stopping) = watch::channel(false);
        let dir = crate::scratch::Scratch::new("kith-joins");
        for shared in [signer, new] {
            tokio::spawn(crate::members::run(shared.clone(), stopping.clone()));
        }
        tokio::spawn(run(new.clone(), dir.to_path_buf(), stopping));
        for _ in 0..300 {
            if !pki::long(ends(), now) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(known(new), Known::Unheard(off));
        assert!(ends() > now && !pki::long(ends(), now));
        drop(stop);
    }

    /// The node with the CA key makes none while it is current only by what the one that asks says: it may have
    /// been thrown out where this node does not hear of it. It is once the others answered its own calls.
    #[tokio::test]
    async fn late_the_signer_is_not_current_by_the_word_of_the_one_that_asks() {
        use crate::lagging::{led, three_with};
        let replicas = three_with("word", None, true).await;
        led(&replicas).await;
        let signer = replicas[0].shared.clone();
        // (A leader is current by its voters' answers: one of the others is to lead.)
        signer.raft.runtime_config().elect(false);
        signer.raft.runtime_config().heartbeat(false);
        let mut leader = &replicas[0];
        for _ in 0..60 {
            leader = led(&replicas).await.0;
            if !Arc::ptr_eq(&leader.shared, &signer) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert!(!Arc::ptr_eq(&leader.shared, &signer), "the signer leads still");
        let at = {
            let state = signer.store.lock().unwrap();
            let node = state.store.get(&format!("Node/{}", signer.members.me()));
            crate::view::Upstream::of(node.unwrap()).unwrap()
        };
        let asks = leader.shared.clone();
        let client = asks.cluster.as_ref().unwrap().to(&at).unwrap();
        let word: serde_json::Map<_, _> = replicas
            .iter()
            .map(|one| one.shared.members.me().to_string())
            .map(|name| (name, serde_json::json!({ "ago": 0, "cpu": 1.0, "memory": 1.0 })))
            .collect();
        for _ in 0..50 {
            let ping = client.post(format!("https://{}/v1/ping", at.address)).json(&word);
            assert_eq!(ping.send().await.unwrap().status(), StatusCode::OK);
            if crate::raft::current(&signer) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            crate::raft::current(&signer),
            "current, as far as Raft and the pings go"
        );
        let ask = async || {
            let sent = client.post(format!("https://{}{PATH}", at.address)).send().await;
            sent.unwrap().status()
        };
        assert_eq!(
            ask().await,
            StatusCode::SERVICE_UNAVAILABLE,
            "made on the caller's word"
        );
        let (stop, stopping) = watch::channel(false);
        tokio::spawn(crate::members::run(signer.clone(), stopping));
        let mut said = StatusCode::SERVICE_UNAVAILABLE;
        for _ in 0..100 {
            said = ask().await;
            if said != StatusCode::SERVICE_UNAVAILABLE {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(said, StatusCode::OK);
        drop(stop);
    }

    /// Three voters that were all off until their certificates had ended weeks ago, and nobody left who
    /// could make new ones: they find each other, elect a leader and take a write. What else an ended
    /// certificate asks is answered while the node asked is current, and not once it has lost the majority;
    /// a deleted node's is refused in either case.
    #[tokio::test]
    async fn late_voters_with_no_issuer_go_on_and_one_cut_off_takes_no_ended_certificate() {
        use crate::lagging::{comes, led, map, three_with};
        let now = kith_api::store::now();
        let replicas = three_with("late", Some(now - 21 * 24 * 3600), false).await;
        let (leader, followers) = led(&replicas).await;
        let admin = crate::access::Caller::Admin;
        assert!(
            crate::api::applied(&followers[0].shared, &admin, map("weeks-later"))
                .await
                .is_ok()
        );
        for replica in &replicas {
            comes(replica, "ConfigMap/default/weeks-later", true).await;
        }
        // (What is asked here is of a follower: a leader's currency is its voters' answers anyway.)
        // (And it stays one: it calls no election.)
        let (asked, asking) = (followers[0].shared.clone(), leader.shared.clone());
        asked.raft.runtime_config().elect(false);
        let at = {
            let state = asked.store.lock().unwrap();
            let node = state.store.get(&format!("Node/{}", asked.members.me()));
            crate::view::Upstream::of(node.unwrap()).unwrap()
        };
        let status = async |path: &str| {
            let client = asking.cluster.as_ref().unwrap().to(&at).unwrap();
            let sent = client.get(format!("https://{}{path}", at.address)).send().await;
            sent.map(|answer| answer.status().as_u16()).map_err(drop)
        };
        // A route no node needs to come back by. That every voter is well, by the word of the very node that
        // asks, is not enough: this one has called nobody yet.
        let metrics = "/v1/node-metrics";
        let word: serde_json::Value = replicas
            .iter()
            .map(|one| {
                (
                    one.shared.members.me().to_string(),
                    serde_json::json!({ "ago": 0, "cpu": 1.0, "memory": 1.0 }),
                )
            })
            .collect::<serde_json::Map<_, _>>()
            .into();
        let client = asking.cluster.as_ref().unwrap().to(&at).unwrap();
        let ping = client
            .post(format!("https://{}/v1/ping", at.address))
            .json(&word)
            .send();
        assert_eq!(ping.await.unwrap().status().as_u16(), 200);
        let mut told = false;
        for _ in 0..50 {
            told = crate::raft::current(&asked);
            if told {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            told,
            "the caller's word makes it current, as far as Raft and the pings go"
        );
        assert_eq!(status(metrics).await, Ok(503), "taken on the caller's word");
        assert_eq!(status("/v1/clock").await, Ok(200));
        // Once it called the others itself, it is.
        let (stop, stopping) = watch::channel(false);
        tokio::spawn(crate::members::run(asked.clone(), stopping));
        let mut said = Err(());
        for _ in 0..100 {
            said = status(metrics).await;
            if said == Ok(200) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(said, Ok(200));
        asked.lost_majority.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(status(metrics).await, Ok(503), "taken by a node that cannot know");
        assert_eq!(status("/v1/clock").await, Ok(200));
        asked.lost_majority.store(false, std::sync::atomic::Ordering::SeqCst);
        // Its Node gone, nothing of it is taken: not even the handshake of a new connection.
        let gone = format!("Node/{}", asking.members.me());
        asked.store.lock().unwrap().store.remove(&gone);
        assert!(matches!(status("/v1/clock").await, Err(()) | Ok(401)));
        let me = &asking.cluster.as_ref().unwrap().me;
        let fresh = crate::cluster::Cluster::new(me.clone(), None).unwrap().to(&at).unwrap();
        assert!(
            fresh
                .get(format!("https://{}/v1/clock", at.address))
                .send()
                .await
                .is_err()
        );
        drop(stop);
    }

    /// Nobody is given a short certificate while a node runs a kithd that knows none, or has not been heard
    /// and nobody has a short one yet; and once such a kithd is back, they are made for ten years again.
    #[tokio::test]
    async fn late_short_ones_are_made_only_where_every_node_knows_them() {
        use crate::cluster::Cluster;
        use crate::cluster::pinned_peer::{at, node, shared_of};
        let ca = Ca::create().unwrap();
        let now = kith_api::store::now();
        let me = node(&ca, "life-a");
        let nodes = ["life-a", "life-b", "life-c"].map(|name| at(name, "127.0.0.1:1", None));
        let shared = shared_of("life", Cluster::new(me.clone(), None).unwrap(), &nodes).await;
        let word = |name: &str, ends: Option<u64>| {
            let mut said = serde_json::json!({ "ago": 0, "cpu": 1.0, "memory": 1.0 });
            if let Some(ends) = ends {
                said["ends"] = ends.into();
            }
            let view = serde_json::from_value(serde_json::json!({ (name): said })).unwrap();
            shared.members.said(name, &view, false);
        };
        assert_eq!(
            (known(&shared), life(&shared, now, "life-a")),
            (Known::Unheard("life-c".into()), pki::FIRST_LIFE)
        );
        word("life-b", Some(now));
        assert_eq!(
            (known(&shared), life(&shared, now, "life-a")),
            (Known::Unheard("life-c".into()), pki::FIRST_LIFE)
        );
        word("life-c", None);
        assert_eq!(
            (known(&shared), life(&shared, now, "life-a")),
            (Known::Older("life-c".into()), pki::FIRST_LIFE)
        );
        // For the one that says so itself it is not: it would get one of ten years by its own word.
        assert_eq!(life(&shared, now, "life-c"), pki::NODE_LIFE);
        assert_eq!(life(&shared, now, "life-b"), pki::FIRST_LIFE);
        word("life-c", Some(u64::MAX));
        assert!(
            shown(&shared, now)["nodes"].is_array(),
            "a word that cannot be reckoned with"
        );
        word("life-c", Some(now));
        assert_eq!(
            (known(&shared), life(&shared, now, "life-a")),
            (Known::All, pki::NODE_LIFE)
        );
        // A node that has just joined has an empty store: nobody in it is not everybody.
        let empty = shared_of("life-empty", Cluster::new(node(&ca, "life-n"), None).unwrap(), &[]).await;
        assert_eq!(known(&empty), Known::Unheard("life-n".into()));
        // The signer has a short one itself and was started again: a node that is off changes nothing.
        let short = Identity {
            cert: crate::lagging::ending(&ca, &me, now + 9 * 24 * 3600),
            ..me
        };
        let again = shared_of("life-again", Cluster::new(short, None).unwrap(), &nodes).await;
        assert_eq!(
            (known(&again), life(&again, now, "life-a")),
            (Known::Unheard("life-c".into()), pki::NODE_LIFE)
        );
        // Half of its days over and no next one: said, with who makes them.
        let day = 24 * 3600;
        again.members.said(
            "life-b",
            &serde_json::from_value(serde_json::json!({
            "life-b": { "ago": 0, "cpu": 1.0, "memory": 1.0, "ends": now + 7 * day } }))
            .unwrap(),
            true,
        );
        let said = shown(&again, now);
        assert_eq!(said["nodes"][0]["node"], "life-a");
        assert_eq!(
            (&said["nodes"][0]["overdue"], &said["nodes"][1]["overdue"]),
            (&false.into(), &true.into()),
            "{said}"
        );
        assert_eq!(
            (said["nodes"][1]["left"].as_i64(), &said["waits"]),
            (Some(7 * day as i64), &serde_json::Value::Null)
        );
        assert!(
            shown(&shared, now)["waits"].is_null()
                && shown(&again, now + 8 * day)["nodes"][1]["left"].as_i64() < Some(0)
        );
        // One that went back to an older kithd does.
        let view = serde_json::from_value(serde_json::json!({ "life-b": { "ago": 0, "cpu": 1.0, "memory": 1.0 } }));
        again.members.said("life-b", &view.unwrap(), true);
        assert_eq!(
            (known(&again), life(&again, now, "life-a")),
            (Known::Older("life-b".into()), pki::FIRST_LIFE)
        );
        assert!(
            shown(&again, now)["waits"]
                .as_str()
                .unwrap()
                .contains("node life-b runs a kithd")
        );
    }

    /// And with the node that holds the CA key back among them, each has a new one at its first look.
    #[tokio::test]
    async fn late_nodes_get_new_certificates_from_an_issuer_that_was_late_itself() {
        use crate::lagging::{led, three_with};
        let now = kith_api::store::now();
        let replicas = three_with("again", Some(now - 21 * 24 * 3600), true).await;
        led(&replicas).await;
        let (stop, stopping) = watch::channel(false);
        let mut dirs = Vec::new();
        for replica in &replicas {
            let dir = crate::scratch::Scratch::new(&format!("kith-late-{}", replica.shared.members.me()));
            tokio::spawn(run(replica.shared.clone(), dir.to_path_buf(), stopping.clone()));
            tokio::spawn(crate::members::run(replica.shared.clone(), stopping.clone()));
            dirs.push(dir);
        }
        let ends = |shared: &Arc<Shared>| {
            let shown = shared.cluster.as_ref().unwrap().live.current();
            pki::validity(&shown.cert[0]).unwrap().1
        };
        for _ in 0..300 {
            if replicas.iter().all(|replica| ends(&replica.shared) > now) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for (replica, dir) in replicas.iter().zip(&dirs) {
            let left = ends(&replica.shared).saturating_sub(now);
            assert!(left.abs_diff(pki::NODE_LIFE.as_secs()) < 120, "{left}");
            assert!(dir.join("node.crt").exists() && dir.join(SERVES).exists());
            // A person's client, which knows the CA alone, is shown one that is good for years.
            let shared = &replica.shared;
            let at = {
                let state = shared.store.lock().unwrap();
                let node = state.store.get(&format!("Node/{}", shared.members.me()));
                crate::view::Upstream::of(node.unwrap()).unwrap()
            };
            let cluster = shared.cluster.as_ref().unwrap();
            let person = crate::cluster::client_for(&cluster.me.ca, None, None).unwrap();
            let answer = person
                .get(format!("https://{}/v1/ca", at.address))
                .send()
                .await
                .unwrap();
            assert_eq!(answer.status(), StatusCode::OK);
            let serves = cluster.live.serves().unwrap();
            let left = pki::validity(&serves.cert[0]).unwrap().1 - now;
            assert!(left.abs_diff(pki::SERVES_LIFE.as_secs()) < 120, "{left}");
            assert_eq!(shown(shared, now)["people"].as_i64(), Some(left as i64));
        }
        drop(stop);
    }
}
