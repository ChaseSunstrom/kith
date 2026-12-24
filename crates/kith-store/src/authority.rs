//! Authorization that survives log compaction. This belongs to the replica, not to the
//! resource export API. Only a successful signed write of access data adds a request.

use crate::{Check, Command, NodeId, State};
use kith_api::store::{HISTORY_LIMIT, Store};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

pub const ACCESS_KINDS: [&str; 5] = ["Role", "RoleBinding", "Identity", "KindDefinition", "Cluster"];

pub fn required(store: &Store) -> bool {
    store.list(Some("Cluster")).any(|r| r.spec["signing"] == "required")
}

pub(crate) fn access(key: &str) -> bool {
    ACCESS_KINDS.contains(&key.split('/').next().unwrap_or_default())
}

/// The signature binds the entire request. Keep a single copy even if an apply writes
/// many kinds. Keep recent deletions and changes too, for a follower that missed them.
/// If the gap cannot be justified from these records, the follower must refuse it.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(crate) struct Authority {
    requests: BTreeMap<u64, (NodeId, Arc<Command>)>,
    latest: BTreeMap<String, u64>,
    recent: VecDeque<u64>,
    /// A deletion is a decision too. Do not revive another Cluster's older grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    withdrawn: Option<u64>,
    /// Log position at which these voters were admitted, and the signed apply
    /// that allowed them. Later learner and address updates do not change it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admission: Option<(u64, u64)>,
    /// The signed request behind each copy of the CA's key in the store's book (T-1844), by its place in the
    /// log. As the book, none is ever let go: a follower proves by them what it missed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    copies: BTreeMap<u64, (NodeId, Arc<Command>)>,
}

fn is_copy(command: &Command) -> bool {
    matches!(crate::inner(command), Command::CaCopy { .. })
}

impl Authority {
    pub fn empty(&self) -> bool {
        self.requests.is_empty() && self.withdrawn.is_none() && self.admission.is_none() && self.copies.is_empty()
    }

    fn pinned(&self, index: u64) -> bool {
        self.withdrawn == Some(index)
            || self.admission.is_some_and(|(_, request)| request == index)
            || self.latest.values().any(|i| *i == index)
    }

    /// Put in `next`, which comes with a snapshot that is taken as it is (signing is open), the requests kept here for
    /// good: without them this node could prove to nobody else what it has.
    pub(crate) fn keep_in(&self, next: &mut Authority) {
        for (at, kept) in &self.copies {
            next.copies.insert(*at, kept.clone());
        }
    }

    fn remember(&mut self, admission: Option<(u64, u64)>) {
        let old = std::mem::replace(&mut self.admission, admission);
        if let Some((_, index)) = old
            && !self.pinned(index)
            && !self.recent.contains(&index)
        {
            self.requests.remove(&index);
        }
    }

    fn retain(&mut self, index: u64, leader: NodeId, command: Arc<Command>) {
        self.requests.insert(index, (leader, command));
        self.recent.push_back(index);
        if self.recent.len() > HISTORY_LIMIT
            && let Some(old) = self.recent.pop_front()
            && !self.pinned(old)
        {
            self.requests.remove(&old);
        }
    }

    pub fn record(&mut self, index: u64, leader: NodeId, command: Arc<Command>) {
        if is_copy(&command) {
            self.copies.insert(index, (leader, command));
            return;
        }
        let mut replaced = BTreeSet::new();
        for key in protected(&command) {
            let deleted = matches!(crate::inner(&command), Command::Delete { .. });
            if key.starts_with("Cluster/") {
                if let Some(old) = self.withdrawn.take()
                    && !self.recent.contains(&old)
                {
                    replaced.insert(old);
                }
                self.withdrawn = deleted.then_some(index);
            }
            let prior = if deleted {
                self.latest.remove(&key)
            } else {
                self.latest.insert(key, index)
            };
            if let Some(old) = prior
                && old != index
                && !self.recent.contains(&old)
            {
                replaced.insert(old);
            }
        }
        for old in replaced {
            if !self.pinned(old) {
                self.requests.remove(&old);
            }
        }
        self.retain(index, leader, command);
    }
}

/// Collect before the command moves into run, publish only on success. Ordinary status
/// writes never copy a request. All variants must say whether they can change access.
pub(crate) fn witness(store: &Store, command: &Command) -> Option<Arc<Command>> {
    let kept = is_copy(command) || !protected(command).is_empty();
    (store.witnessed() && matches!(command, Command::Signed { .. }) && kept).then(|| Arc::new(command.clone()))
}

fn protected(command: &Command) -> Vec<String> {
    match crate::inner(command) {
        Command::Apply { resources, .. } | Command::Install { resources, .. } => resources
            .iter()
            .filter(|r| ACCESS_KINDS.contains(&r.kind.as_str()))
            .map(|r| r.key())
            .collect(),
        Command::Delete { key } | Command::Rollback { key, .. } => {
            if access(key) {
                vec![key.clone()]
            } else {
                Vec::new()
            }
        }
        Command::Signed { .. }
        | Command::DeleteVolume { .. }
        | Command::Import { .. }
        | Command::Status { .. }
        | Command::Report { .. }
        | Command::Patch { .. }
        | Command::Mark
        | Command::MarkSigned
        | Command::MarkChecked
        | Command::MarkTimed
        | Command::MarkGuarded
        | Command::MarkWitnessed
        | Command::MarkHooks
        | Command::MarkRegistration
        | Command::MarkDrain
        | Command::MarkFields
        | Command::CaCopy { .. }
        | Command::Register { .. }
        | Command::DeleteNow { .. } => Vec::new(),
    }
}

/// Verify against what the receiving replica already trusts. The sender's indexes into
/// the requests are never authoritative. Rebuild them from the verified sequence.
pub(crate) fn check_snapshot(local: &State, next: &mut State, check: &Check) -> Result<(), String> {
    if !required(&local.store) {
        return Ok(());
    }
    if crate::format_of(&next.store) < crate::format_of(&local.store) {
        return Err("snapshot would lower the local store format".into());
    }
    let before = local.membership.membership().get_joint_config();
    let after = next.membership.membership().get_joint_config();
    // A second change may end back at our original set. Its newer
    // admission must still be checked at its own position and retained.
    let newer = next.authority.admission.filter(|(at, _)| *at > local.index());
    let mut membership_at = if before != after || newer.is_some() {
        let index = next
            .membership
            .log_id()
            .as_ref()
            .map(|id| id.index)
            .filter(|i| *i > local.index() && *i <= next.index())
            .ok_or("snapshot changes voters outside its new log entries")?;
        // A learner/address update can be later than a second Cluster apply.
        // The claimed position only selects where to recheck the signed history.
        let admitted = newer.map_or(index, |(at, _)| at);
        if admitted > index {
            return Err("voter admission follows the snapshot membership".into());
        }
        Some(admitted)
    } else {
        None
    };
    let mut verified = local.authority.clone();
    let mut expected = std::borrow::Cow::Borrowed(&local.store);
    // A snapshot can cross several joint changes. The left side of a
    // later joint must be known locally or have its own earlier decision.
    let from = match after.as_slice() {
        [from, _] if before != after && before.last() != Some(from) => Some(from),
        _ => None,
    };
    let mut known_from = from.is_none() || verified.voters(&expected).as_ref() == from;
    let admit = |verified: &mut Authority, store: &Store, at, known_from: bool| -> Result<(), String> {
        if !known_from {
            return Err("snapshot lacks the previous voter decision".into());
        }
        let approved = verified.voters(store).unwrap_or_default();
        if let Some((_, request)) = newer {
            // Rebuild the reference from the verified requests. A claimed
            // later admission cannot borrow an old joint's right to finish.
            if after.is_empty() {
                return Err("snapshot admission lacks a voter decision".into());
            }
            transition(&[], after, &approved, true)?;
            verified.admitted(at, &[], after);
            if verified.admission != Some((at, request)) {
                return Err("snapshot voter decision differs from the replay".into());
            }
        } else {
            transition(before, after, &approved, true)?;
            verified.admitted(at, before, after);
        }
        Ok(())
    };
    // In the log's order, each copy of the CA's key among the requests that say whose key signed for it. (One
    // signed by the key of a Cluster that came and went in more changes than are kept cannot be shown, and the
    // snapshot is refused, as for an access change whose signer is gone.)
    let requests = next.authority.requests.iter().chain(&next.authority.copies);
    for (&index, (leader, request)) in requests.collect::<BTreeMap<_, _>>() {
        if index <= local.index() {
            continue;
        }
        if !next.store.witnessed() || index > next.index() {
            return Err("snapshot request outside the witnessed log".into());
        }
        if let Some(at) = membership_at
            && index >= at
        {
            if index == at {
                return Err("one log position cannot be a signed request and a voter change".into());
            }
            // Replay up to the membership entry first. A later signature cannot
            // retroactively authorize it, even in a snapshot spanning both.
            admit(&mut verified, &expected, at, known_from)?;
            membership_at = None;
        }
        let Command::Signed {
            header, body, command, ..
        } = request.as_ref()
        else {
            return Err("snapshot needs a signed request".into());
        };
        if crate::header(header)?.who != "local socket" || !is_copy(request) && protected(request).is_empty() {
            return Err("snapshot access changes need a signed admin request".into());
        }
        // The compatibility certificate route lets a node generate a key after
        // an empty request. That signature does not attest the generated key.
        if body.is_empty()
            && matches!(command.as_ref(), Command::Apply { resources, .. }
            if resources.iter().any(|r| r.kind == "Identity" && r.spec.get("publicKey").is_some()))
        {
            return Err("snapshot needs a signed request covering the Identity public key".into());
        }
        // This is the same hook that verifies signatures, the request body and signer
        // rights on ordinary entries. No key or replay book from the snapshot is used.
        let store = expected.to_mut();
        // No snapshot says where in the log the marks of its formats are, but each was before the first entry that
        // needs it, and that of format 7 before the first request kept. A node that was away for a mark starts from
        // an older format, and would refuse what the log took: so it is moved on as far as this request needs, and
        // never past the snapshot's own store.
        let needs = crate::WITNESSED.max(crate::needs(store, request));
        crate::advance(store, needs.min(crate::format_of(&next.store))).map_err(|e| e.to_string())?;
        (check)(store, request, *leader).map_err(|e| format!("snapshot access at {index}: {e}"))?;
        store.entry(index);
        // The earlier create may have aged out. Run the verified envelope
        // in full so its nonce and proposal time are still recorded. Only
        // an already absent target of this exact Delete has the desired result.
        match crate::run(store, request.as_ref().clone()) {
            Ok(_) => {}
            Err(kith_api::store::Error::NotFound(missing)) if matches!(command.as_ref(), Command::Delete {key} if *key == missing && store.get(key).is_none()) =>
                {}
            Err(e) => return Err(format!("snapshot access at {index}: {e}")),
        }
        store.entry(0);
        verified.record(index, *leader, request.clone());
        if !known_from && verified.voters(&expected).as_ref() == from {
            known_from = true;
        }
    }
    next.store.verify_access(&expected, &ACCESS_KINDS)?;
    if next.store.ca_copies() != expected.ca_copies() {
        return Err("snapshot has a record of a copy of the CA's key that no signed request in it makes".into());
    }
    if let Some(at) = membership_at {
        admit(&mut verified, &expected, at, known_from)?;
    }
    if verified.withdrawn != next.authority.withdrawn {
        return Err("snapshot withdrawal differs from the signed history".into());
    }
    next.authority = verified;
    Ok(())
}

type Voters = BTreeSet<NodeId>;
type Members = openraft::Membership<NodeId, openraft::BasicNode>;

impl State {
    /// None: the old automatic policy. Some(empty): keep the present voters. Otherwise
    /// the exact set the last admitted admin apply of a Cluster requested at format 7.
    /// Reading the spec alone would turn a previously inert field into a grant.
    pub fn voter_policy(&self) -> Option<Voters> {
        if !self.store.witnessed() || !required(&self.store) {
            return None;
        }
        Some(self.authority.voters(&self.store).unwrap_or_default())
    }

    /// The leader and followers check the same step, including an interrupted joint change.
    pub fn allow_voters(&self, next: &[Voters]) -> Result<(), String> {
        let Some(approved) = self.voter_policy() else {
            return Ok(());
        };
        let previous = self.membership.membership().get_joint_config();
        transition(previous, next, &approved, false)
    }

    pub(crate) fn accept_membership(&mut self, id: openraft::LogId<NodeId>, next: Members) -> Result<(), String> {
        let after = next.get_joint_config();
        self.allow_voters(after)?;
        let before = self.membership.membership().get_joint_config();
        if before != after {
            self.authority.admitted(id.index, before, after);
        }
        self.membership = openraft::StoredMembership::new(Some(id), next);
        Ok(())
    }
}

impl Authority {
    fn admitted(&mut self, index: u64, before: &[Voters], after: &[Voters]) {
        if matches!((before, after), ([_, to], [finish]) if to == finish) {
            // Already authorized on entering the joint configuration.
            return;
        }
        let request = self
            .latest
            .iter()
            .filter(|(k, _)| k.starts_with("Cluster/"))
            .map(|(_, i)| *i)
            .max();
        self.remember(request.map(|i| (index, i)));
    }

    fn voters(&self, store: &Store) -> Option<Voters> {
        // A cluster may have more than one Cluster resource. The most recently
        // applied one decides. Conflicting instructions in one batch do not decide.
        let mut decision = None;
        let mut newest = self.withdrawn.unwrap_or_default();
        for live in store.list(Some("Cluster")) {
            let key = live.key();
            let Some(&index) = self.latest.get(&key) else { continue };
            if index < newest {
                continue;
            }
            let voters = self.applied_voters(index, &key, live);
            // An omission or conflict blocks only its own batch. A newer batch
            // supersedes it regardless of the order of the Cluster names.
            decision = if index == newest && decision != voters {
                None
            } else {
                voters
            };
            newest = index;
        }
        decision
    }

    fn applied_voters(&self, index: u64, key: &str, live: &kith_api::Resource) -> Option<Voters> {
        let (_, request) = self.requests.get(&index)?;
        let Command::Signed { header, command, .. } = request.as_ref() else {
            return None;
        };
        if crate::header(header).ok()?.who != "local socket" {
            return None;
        }
        let Command::Apply { resources, .. } = command.as_ref() else {
            return None;
        };
        let sent = resources.iter().rev().find(|r| r.key() == key)?;
        if sent.spec != live.spec {
            return None;
        }
        let names = sent.spec["voters"].as_array()?;
        let voters: Voters = names
            .iter()
            .map(|n| n.as_str().map(crate::node_id))
            .collect::<Option<_>>()?;
        (names.len() == voters.len()).then_some(voters)
    }
}

/// Compare the joint configurations, not their union. A joint majority and a
/// majority of the union can make different decisions with precisely the same IDs.
fn transition(previous: &[Voters], next: &[Voters], approved: &Voters, snapshot: bool) -> Result<(), String> {
    if previous == next {
        return Ok(());
    }
    // Admission to [A,B] already authorized B. A newer decision can start
    // another change, but can never strand the cluster between A and B.
    if matches!((previous, next), ([_, to], [finish]) if finish == to && !to.is_empty()) {
        return Ok(());
    }
    let allowed = match (previous, next) {
        (_, [to] | [_, to]) if snapshot => to == approved,
        ([old] | [_, old], [from, to]) => old == from && to == approved,
        ([old, _], [finish]) => old == finish && finish == approved,
        _ => false,
    };
    if allowed && !approved.is_empty() {
        Ok(())
    } else {
        Err("changing Raft voters under required signing needs the admin's signed Cluster.spec.voters".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_finishes_the_admitted_joint_even_after_the_decision_changes() {
        let a: Voters = [1, 2].into();
        let b: Voters = [1, 2, 3].into();
        let c: Voters = [2, 3].into();
        let joint = [a.clone(), b.clone()];
        for pending in [&c, &Voters::new()] {
            transition(&joint, std::slice::from_ref(&b), pending, false).unwrap();
            assert!(transition(std::slice::from_ref(&a), &joint, pending, false).is_err());
            assert!(transition(&joint, std::slice::from_ref(&a), pending, false).is_err());
        }
        transition(&joint, std::slice::from_ref(&a), &a, false).unwrap();
        transition(&joint, &[b.clone(), c.clone()], &c, false).unwrap();
        assert!(transition(&joint, &[a.clone(), c.clone()], &c, false).is_err());
        assert!(transition(&joint, std::slice::from_ref(&c), &c, false).is_err());
    }

    /// Creating the snapshot view must not duplicate every signed request body.
    #[test]
    fn signed_header_snapshot_view_shares_immutable_requests() {
        let mut authority = Authority::default();
        let request = Command::Signed {
            proposed_at: Some(1),
            header: String::from("test"),
            method: String::from("POST"),
            path: String::from("/v1/apply"),
            body: "A".repeat(1 << 20),
            command: Box::new(Command::Apply {
                resources: vec![],
                at: 1,
            }),
        };
        authority.record(1, 1, Arc::new(request));
        let view = authority.clone();
        let bytes = |a: &Authority| {
            let command: &Command = &a.requests[&1].1;
            let Command::Signed { body, .. } = command else {
                unreachable!()
            };
            body.as_ptr()
        };
        let copies = 1 + usize::from(bytes(&authority) != bytes(&view));
        assert_eq!(copies, 1, "a one MiB signed body occupies {copies} distinct buffers");
    }
}

/// Access decisions at one applied position. Requests only come from the
/// verified local log or the result of check_snapshot. A peer can corroborate
/// this copy, but its answer is never deserialized as commands or applied.
pub struct Continuity {
    pub cut: u64,
    requests: BTreeMap<u64, (NodeId, Arc<Command>)>,
    pub nodes: BTreeMap<String, NodeAccess>,
    pub rules: BTreeMap<String, kith_api::Resource>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub struct NodeAccess {
    pub raft_id: Option<String>,
    pub certificate: Option<String>,
    pub trust: String,
}

impl NodeAccess {
    pub(crate) fn of(node: &kith_api::Resource) -> Self {
        let field = |key: &str| node.status.as_ref().and_then(|s| s[key].as_str()).map(str::to_owned);
        Self {
            raft_id: field("raftId"),
            certificate: field("certificate"),
            trust: node.spec["trust"].as_str().unwrap_or("control").to_owned(),
        }
    }
}

impl State {
    /// Refuse to describe a point we can no longer establish. A machine can
    /// be ahead on ordinary work without missing the requested comparison.
    pub fn continuity(&self, cut: u64) -> Result<Continuity, String> {
        if cut > self.index() {
            return Err(format!("only applied through {}", self.index()));
        }
        if cut < self.access_since() {
            return Err(format!("access or Node history unavailable at {cut}"));
        }
        let mut nodes = BTreeMap::new();
        for node in self.store.list(Some("Node")) {
            let name = &node.metadata.name;
            if self
                .store
                .get(&format!("Node/{name}"))
                .is_none_or(|stored| !std::ptr::eq(stored, node))
            {
                return Err("Node name differs from its store key".into());
            }
            nodes.insert(name.clone(), NodeAccess::of(node));
        }
        let mut rules = BTreeMap::new();
        for kind in ACCESS_KINDS {
            for r in self.store.list(Some(kind)) {
                let mut rule = r.clone();
                rule.status = None;
                rules.insert(rule.key(), rule);
            }
        }
        Ok(Continuity {
            cut,
            requests: self.authority.requests.clone(),
            nodes,
            rules,
        })
    }

    /// A new registration for this name preceded a verified admin voter
    /// decision naming it. Status alone cannot establish re-admission.
    pub fn readmitted(&self, name: &str) -> bool {
        let Some((born, _)) = self.store.born(&format!("Node/{name}")) else {
            return false;
        };
        let Some(policy) = self.voter_policy() else {
            return false;
        };
        if born == 0 || !policy.contains(&crate::node_id(name)) {
            return false;
        }
        self.store.list(Some("Cluster")).any(|r| {
            let key = r.key();
            self.authority.latest.get(&key).is_some_and(|&index| {
                index > born && self.authority.applied_voters(index, &key, r).as_ref() == Some(&policy)
            })
        })
    }

    pub fn voters(&self) -> BTreeSet<NodeId> {
        self.membership.membership().voter_ids().collect()
    }
}

impl Continuity {
    /// Ordered, newline-delimited records. The leading field identifies the
    /// first difference without printing credentials, bodies or peer input.
    /// Encode after releasing the state lock. Stop even within a single record.
    pub fn encode(&self, limit: usize) -> Result<Vec<u8>, String> {
        use std::io::{self, Write};
        struct Bounded(Vec<u8>, usize);
        impl Write for Bounded {
            fn write(&mut self, part: &[u8]) -> io::Result<usize> {
                if part.len() > self.1 - self.0.len() {
                    return Err(io::Error::other("access comparison exceeds the byte limit"));
                }
                self.0.extend_from_slice(part);
                Ok(part.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        fn line(out: &mut Bounded, key: &str, value: &impl Serialize) -> Result<(), String> {
            serde_json::to_writer(&mut *out, &(key, value)).map_err(|e| e.to_string())?;
            out.write_all(b"\n").map_err(|e| e.to_string())
        }
        let mut out = Bounded(Vec::new(), limit);
        line(&mut out, "cut", &self.cut)?;
        for (at, request) in &self.requests {
            line(&mut out, &format!("request {at}"), request)?;
        }
        for (name, node) in &self.nodes {
            line(&mut out, &format!("Node/{name}"), node)?;
        }
        for (key, rule) in &self.rules {
            line(&mut out, key, rule)?;
        }
        Ok(out.0)
    }

    pub fn compare(local: &[u8], peer: &[u8]) -> Result<(), String> {
        let mut other = peer.split_inclusive(|&b| b == b'\n');
        for record in local.split_inclusive(|&b| b == b'\n') {
            if Some(record) != other.next() {
                let name = serde_json::from_slice::<(String, serde::de::IgnoredAny)>(record)
                    .map(|(key, _)| key)
                    .unwrap_or_else(|_| "access record".to_owned());
                return Err(format!("missing or different {name}"));
            }
        }
        if other.next().is_some() {
            return Err("extra access or Node record".into());
        }
        Ok(())
    }
}
