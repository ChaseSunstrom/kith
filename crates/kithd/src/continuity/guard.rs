//! Distinguish a long loss of contact from a brief election or clock adjustment.
use super::{Duration, Instant, NodeId, Recovery, Session};
use std::time::SystemTime;

#[derive(Clone, Copy)]
pub(super) struct Sample {
    mono: Instant,
    boot: Duration,
    wall: SystemTime,
}

impl Sample {
    pub(super) fn now() -> Self {
        let boot = nix::time::clock_gettime(nix::time::ClockId::CLOCK_BOOTTIME)
            .map(Duration::from)
            .unwrap_or_default();
        Self {
            mono: Instant::now(),
            boot,
            wall: SystemTime::now(),
        }
    }

    // BOOTTIME includes a host's sleep. A virtual machine can instead see
    // only a jump of real time when its host resumes it. A forward clock
    // correction costs a comparison. A backward step never erases a gap.
    fn interrupted(self, last: Self) -> bool {
        let elapsed = self.mono.saturating_duration_since(last.mono);
        let limit = elapsed.saturating_add(Duration::from_millis(250));
        elapsed > crate::raft::CURRENT
            || self.boot.saturating_sub(last.boot) > limit
            || self.wall.duration_since(last.wall).is_ok_and(|gap| gap > limit)
    }
}

impl Recovery {
    pub(super) fn pause(&self, s: &mut Session) {
        s.returning = true;
        // A comparison started before another interruption cannot clear it.
        s.generation = s.generation.wrapping_add(1);
    }

    fn sample(&self, s: &mut Session, now: Sample) {
        if now.interrupted(s.sample) && s.pins.is_some() {
            self.pause(s);
            s.heard = None;
            s.leader_commit = None;
            s.through = 0;
        }
        s.sample = now;
    }

    pub(crate) fn leader(&self, leader: Option<NodeId>, last: u64) {
        let mut s = self.session();
        self.sample(&mut s, Sample::now());
        if s.leader != leader {
            s.leader = leader;
            s.leader_commit = None;
            s.through = 0;
            s.from = None;
        } else {
            s.through = s.through.min(last);
        }
    }

    // A brief election can leave a voter without a leader. Losing the
    // leader's identity alone says nothing about how long we were away.
    pub(super) fn expire(&self, s: &mut Session) {
        let now = Sample::now();
        self.sample(s, now);
        self.expire_at(s, now.boot);
    }

    pub(super) fn expire_at(&self, s: &mut Session, boot: Duration) {
        if s.pins.is_some() && s.heard.is_some() && boot.saturating_sub(s.heard_boot) > crate::raft::CURRENT {
            self.pause(s);
        }
    }

    pub(crate) fn quorum(&self, age: Duration) {
        let mut s = self.session();
        self.expire(&mut s);
        // Re-reading an old acknowledgement must not renew its lease.
        let at = s.sample.boot.saturating_sub(age);
        if age <= crate::raft::CURRENT && s.leader == Some(self.me) && (s.heard.is_none() || at > s.heard_boot) {
            s.heard = s.sample.mono.checked_sub(age);
            s.heard_boot = at;
            s.from = None;
        }
    }

    // Serialize our own wall-clock step with the sampler. Keep checking
    // the two elapsed-time clocks, including sleep during the step.
    pub(crate) fn step_clock(&self, set: impl FnOnce() -> std::io::Result<()>) -> std::io::Result<()> {
        let mut s = self.session();
        self.sample(&mut s, Sample::now());
        set()?;
        self.after_step(&mut s, Sample::now());
        Ok(())
    }

    fn after_step(&self, s: &mut Session, now: Sample) {
        // A guest can be paused with all its clocks stopped. Our own
        // forward step can be the only observable sign of that absence.
        if !now
            .wall
            .duration_since(s.sample.wall)
            .is_ok_and(|d| d > crate::raft::CURRENT)
        {
            s.sample.wall = now.wall;
        }
        self.sample(s, now);
    }

    pub(super) fn heard_now(&self, s: &mut Session) {
        let now = Sample::now();
        self.sample(s, now);
        s.heard_boot = now.boot;
    }
}

#[test]
fn a_paused_guest_compares_on_contact_after_our_own_large_forward_step() {
    // No elapsed monotonic or boot time. Only kithd's clock correction
    // shows how long the suspended guest was away.
    let dir = crate::scratch::Scratch::new("guest-clock");
    let recovery = Recovery::open(&dir, 1, &kith_store::State::default());
    let mut s = recovery.session();
    s.pins = Some(super::Pins {
        me: 1,
        others: Default::default(),
    });
    s.leader = Some(2);
    s.from = s.leader;
    s.heard = Some(s.sample.mono);
    s.heard_boot = s.sample.boot;
    s.leader_commit = Some(10);
    let mut clock = s.sample;
    for step in [Duration::from_millis(500), crate::raft::CURRENT] {
        clock.wall += step;
        recovery.after_step(&mut s, clock);
        assert!(!s.returning);
    }
    clock.wall -= Duration::from_secs(60);
    recovery.after_step(&mut s, clock);
    assert!(!s.returning);
    clock.wall += crate::raft::CURRENT + Duration::from_millis(1);
    recovery.after_step(&mut s, clock);
    assert!(s.returning, "the forward step must trigger a new comparison");
    assert!(s.heard.is_none());
    drop(s);
    recovery.contact(Instant::now(), Some(42), 42);
    assert!(!recovery.policy_current(Some(2), 42));
    assert_eq!(recovery.session().through, 42);
}

#[test]
fn a_clock_step_must_not_erase_the_append_that_keeps_worker_views_available() {
    let dir = crate::scratch::Scratch::new("worker-clock");
    let recovery = Recovery::open(&dir, 1, &kith_store::State::default());
    recovery.leader(Some(2), 10);
    let accepted = Instant::now();
    recovery.contact(accepted, Some(10), 10);
    assert_eq!(recovery.heard(), Some(accepted));
    assert!(recovery.policy_current(Some(2), 10));
    let mut s = recovery.session();
    s.pins = Some(super::Pins {
        me: 1,
        others: Default::default(),
    });
    let mut stepped = s.sample;
    stepped.wall += Duration::from_secs(30);
    recovery.after_step(&mut s, stepped);
    drop(s);
    assert!(!recovery.policy_current(Some(2), 10));
    assert_eq!(
        recovery.heard(),
        Some(accepted),
        "worker views still use the last accepted append"
    );
}
