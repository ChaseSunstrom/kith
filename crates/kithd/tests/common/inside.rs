//! A test that starts itself again in namespaces of its own (`#[path = "common/inside.rs"] mod inside;`).
//! The second run says in a file that it got there, and the first demands that word: a test program that
//! runs no test (one that is `#[ignore]`d or has another name by now) ends well too, and nothing was tested.

use std::path::Path;
use std::process::Command;

/// Names the file, in the second run.
const PROOF: &str = "KITH_IN_NAMESPACE";

/// Whether this is the second run of `test`, which then goes on with it.
pub fn here(test: &str) -> bool {
    let Some(proof) = std::env::var_os(PROOF) else {
        return false;
    };
    std::fs::write(proof, test).unwrap();
    true
}

/// Whether `unshare FLAGS` works here for whoever runs the tests.
pub fn can(flags: &[&str]) -> bool {
    let tried = Command::new("unshare").args(flags).arg("true").status();
    tried.is_ok_and(|status| status.success())
}

/// Runs `test` alone again under `unshare FLAGS`, after the shell's `setup`. Panics unless it ran there
/// and passed.
pub fn again(flags: &[&str], setup: &str, test: &str) {
    let proof = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{test}.{}.ran", std::process::id()));
    let _ = std::fs::remove_file(&proof);
    // (Asked for here, so not left out for being opt-in.)
    let script = format!("{setup} && exec \"$0\" --exact \"$1\" --include-ignored --nocapture");
    let status = Command::new("unshare")
        .args(flags)
        .args(["sh", "-c", &script])
        .arg(std::env::current_exe().unwrap())
        .arg(test)
        .env(PROOF, &proof)
        .status()
        .unwrap();
    let ran = std::fs::read_to_string(&proof).is_ok_and(|said| said == test);
    let _ = std::fs::remove_file(&proof);
    assert!(status.success(), "{test} failed inside its namespaces");
    assert!(ran, "{test} did not run inside its namespaces: nothing was tested");
}

/// A name no test has: the program ends well, and that is not taken for a pass.
#[test]
#[should_panic(expected = "nothing was tested")]
fn a_second_run_that_runs_no_test_is_no_pass() {
    if !can(&["-Urn"]) {
        panic!("skipped: no unprivileged user namespaces here, so nothing was tested");
    }
    again(&["-Urn"], "true", "a_test_that_is_not_there");
}
