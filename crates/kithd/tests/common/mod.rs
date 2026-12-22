//! What the kithd integration tests share (each test file is its own crate, and takes this with `mod common;`).

/// A Workload name no other test or run shares: a unit's systemd name (`w_team_NAME_0_main`) and container id are made
/// from it, and a kithd that sets up a name another kithd runs kills that one's unit (exit 137, restarts, a pod that is
/// Pending). The process id tells runs (lanes) apart, the counter tests of one run; short, for the 52-character limit.
pub fn unique(base: &str) -> String {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    format!(
        "{base}{:x}x{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

#[test]
fn two_unique_names_differ_in_a_run_and_are_short() {
    let (one, two) = (unique("tool"), unique("tool"));
    assert_ne!(one, two);
    assert!(one.starts_with("tool") && two.starts_with("tool"));
    // The systemd unit name `w_default_NAME_0_main` must fit in 52 characters.
    assert!(format!("w_default_{one}_0_main").len() <= 52, "{one}");
}
