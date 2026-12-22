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

fn access(key: &str) -> bool {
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
}

impl Authority {
    pub fn empty(&self) -> bool {
        self.requests.is_empty() && self.withdrawn.is_none() && self.admission.is_none()
    }

    fn pinned(&self, index: u64) -> bool {
        self.admission.is_some_and(|(_, request)| request == index) || self.latest.values().any(|i| *i == index)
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
        let mut replaced = BTreeSet::new();
        for key in protected(&command) {
            let deleted = matches!(crate::inner(&command), Command::Delete { .. });
            if key.starts_with("Cluster/") {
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
    (store.witnessed() && matches!(command, Command::Signed { .. }) && !protected(command).is_empty())
        .then(|| Arc::new(command.clone()))
}

fn protected(command: &Command) -> Vec<String> {
    match crate::inner(command) {
        Command::Apply { resources, .. } => resources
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
        | Command::MarkWitnessed => Vec::new(),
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
    let mut membership_at = if before != after {
        let index = next
            .membership
            .log_id()
            .as_ref()
            .map(|id| id.index)
            .filter(|i| *i > local.index() && *i <= next.index())
            .ok_or("snapshot changes voters outside its new log entries")?;
        // A learner/address update can be later than a second Cluster apply.
        // The claimed position only selects where to recheck the signed history.
        let admitted = next
            .authority
            .admission
            .map(|(at, _)| at)
            .filter(|at| *at > local.index() && *at <= index)
            .unwrap_or(index);
        Some(admitted)
    } else {
        None
    };
    let mut verified = local.authority.clone();
    let mut expected = std::borrow::Cow::Borrowed(&local.store);
    for (&index, (leader, request)) in &next.authority.requests {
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
            transition(before, after, &verified.voters(&expected).unwrap_or_default(), true)?;
            verified.admitted(at, before, after);
            membership_at = None;
        }
        let Command::Signed {
            header, body, command, ..
        } = request.as_ref()
        else {
            return Err("snapshot needs a signed request".into());
        };
        if crate::header(header)?.who != "local socket" || protected(request).is_empty() {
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
        (check)(store, request, *leader).map_err(|e| format!("snapshot access at {index}: {e}"))?;
        store.entry(index);
        crate::run(store, request.as_ref().clone()).map_err(|e| format!("snapshot access at {index}: {e}"))?;
        store.entry(0);
        verified.record(index, *leader, request.clone());
    }
    next.store.verify_access(&expected, &ACCESS_KINDS)?;
    if let Some(at) = membership_at {
        let approved = verified.voters(&expected).unwrap_or_default();
        transition(before, after, &approved, true)?;
        verified.admitted(at, before, after);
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
        ([old] | [_, old], [from, to]) => old == from && to == approved,
        ([old, _], [finish]) => old == finish && finish == approved,
        // A snapshot may span both entries of a joint change.
        ([_], [to]) => snapshot && to == approved,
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
