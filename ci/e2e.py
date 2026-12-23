#!/usr/bin/env python3
"""The opt-in tests (KITH_E2E=1): clusters of real kithds, containers, the README's first run.

    python3 ci/e2e.py               build and run them all: exit 1 when one fails
    python3 ci/e2e.py cluster e2e   only these targets (names as in TARGETS)
    python3 ci/e2e.py --release     before a release: the test beside the last release must run too
    python3 ci/e2e.py --older REV   that test beside a build of REV, not of the last release
    python3 ci/e2e.py --self-test   what is read from a test program's output

A plain `cargo test` leaves them out, and five were red for weeks with nobody told. A test that
cannot run here (no systemd user session, no user namespaces, a tool missing) passes and says
`skipped: WHY`, which cargo hides: each such line is printed here as `SKIPPED target: test: why`.
Nothing run at all is a failure. Each target's whole output is in target/e2e/.

They are built as a plain `cargo test` builds them (KITH_E2E is set only to run them), so this
rebuilds nothing a gate has just built. It needs the network (images), a cgroup of the user's
(a login's session or `systemd-run --user --scope`) and unprivileged user namespaces.

A cluster is upgraded node by node, so one test stands the last release's kithd beside today's
(KITH_OLDER_KITHD names it). It is built here from its tag (vN...; UNRELEASED while there is none),
once: it stays in ~/.cache/kith/older/COMMIT. Where that cannot be, the test is skipped, and says why.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Several at a time: they mostly wait for each other's kithds, and their deadlines grow with the load.
THREADS = 4
# name: (package, cargo's target, before the program, its arguments)
ALONE = ["unshare", "-Urn"]
TARGETS = {
    "cluster": ("kithd", "cluster", [], []),
    "e2e": ("kithd", "e2e", [], []),
    "services": ("kithd", "services", [], []),
    "metrics": ("kithd", "metrics", [], []),
    "runtime": ("kith-runtime", "e2e", [], []),
    "mesh": ("kith-mesh", "e2e", [], []),
    # Unit tests of the same kind. The kernel's tables are one to a namespace: one test at a time.
    "mesh-kernel": ("kith-mesh", "lib", ALONE, ["--test-threads", "1", "people::", "exit::", "pod::"]),
    "kithd-kernel": (
        "kithd",
        "bin",
        ALONE,
        ["--test-threads", "1", "levels::", "people_device", "peers_route_real_kernel", "mesh_restart_after_use"],
    ),
    "dhcp": ("kithd", "bin", [], ["init_dhcp_takes_an_address"]),
}
# (These are `#[ignore]`d without KITH_E2E at build time, and nothing else in the target is.)
IGNORED = {"cluster"}
# Programs with a main of their own: how they end is all they say.
PLAIN = {"mesh"}
# The test that needs the last release's kithd, where this checkout has it.
OLDER = "an_older_kithd_stands_beside_newer_ones_through_an_upgrade_and_back"
# What stands for the last release while no release has a tag: the recorded base of the three-node
# rollout (T-1610), store format 4, so the oldest kithd an update is known to start from.
UNRELEASED = "c89074def1385c48fac84ffc0d2dca3f1c89ed2b"
CACHE = os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "kith/older")
# What must run where this is asked for: a skip of it is a failure (the page a newcomer follows first).
MUST = {"readme_first_run_is_what_happens"}


def skips(text):
    """[(test, why)] of each test in `text` (libtest's, with --show-output) that says it was skipped."""
    found, test = [], "?"
    for line in text.splitlines():
        if head := re.fullmatch(r"---- (\S+) stdout ----", line):
            test = head[1]
        elif said := re.match(r"(?:::warning title=SKIP::SKIP \(not a pass\): |(?:\w+: )?skipped: )(.+)", line):
            if (test, said[1]) not in found:
                found.append((test, said[1]))
        elif line in ("successes:", "failures:"):
            test = "?"
    return found


def counts(text):
    """(passed, failed) by the last summary in `text` (one before it is of a test run again in a
    namespace), or None: the program did not get to its end."""
    said = re.findall(r"^test result: \w+\. (\d+) passed; (\d+) failed;", text, re.M)
    return (int(said[-1][0]), int(said[-1][1])) if said else None


def failures(text):
    """What the failed tests of `text` said."""
    return text.split("\nfailures:\n", 1)[1] if "\nfailures:\n" in text else text[-4000:]


def built(names):
    """{(package, target): (program, the package's folder)} of what `names` need, built."""
    wanted = {TARGETS[name][:2] for name in names}
    found = {}
    for package in sorted({package for package, _ in wanted}):
        kinds = [kind for of, kind in sorted(wanted) if of == package]
        args = [arg for kind in kinds for arg in ([f"--{kind}s"] if kind == "bin" else ["--lib"] if kind == "lib" else ["--test", kind])]
        command = ["cargo", "test", "--no-run", "--message-format=json-render-diagnostics", "-p", package, *args]
        out = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, text=True)
        if out.returncode:
            sys.exit(f"e2e: building the tests of {package} failed")
        for line in out.stdout.splitlines():
            said = json.loads(line) if line.startswith("{") else {}
            if said.get("reason") != "compiler-artifact" or not said.get("executable") or not said["profile"]["test"]:
                continue
            kind = said["target"]["kind"][0]
            name = said["target"]["name"] if kind == "test" else kind
            found[package, name] = (said["executable"], os.path.dirname(said["manifest_path"]))
    return found


def git(*args):
    """What git says, or None where it fails."""
    out = subprocess.run(["git", *args], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return out.stdout.strip() if out.returncode == 0 else None


def older(rev):
    """(the kithd of `rev`, or of the last release before this commit, None), or (None, why not)."""
    if named := os.environ.get("KITH_OLDER_KITHD"):
        return named, None
    # (From the parent: a commit that is a release itself stands beside the one before it.)
    rev = rev or git("describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "HEAD^") or UNRELEASED
    commit = git("rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")
    if not commit:
        return None, f"{rev} is no commit here"
    kept = os.path.join(CACHE, commit, "kithd")
    if os.path.exists(kept):
        return kept, None
    began = time.monotonic()
    print(f"e2e: building the kithd of {rev} ({commit[:8]}), once", flush=True)
    # (A folder of this process, renamed when whole: another run may build the same.)
    work = f"{os.path.dirname(kept)}.{os.getpid()}"
    try:
        os.makedirs(f"{work}/src")
        tar = subprocess.run(["git", "archive", commit], cwd=ROOT, stdout=subprocess.PIPE, check=True).stdout
        subprocess.run(["tar", "-x", "-C", f"{work}/src"], input=tar, check=True)
        env = {name: value for name, value in os.environ.items() if name not in ("CARGO_TARGET_DIR", "KITH_E2E")}
        env.update(CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0")
        command = ["cargo", "build", "-q", "--locked", "-p", "kithd", "--target-dir", f"{work}/target"]
        subprocess.run(command, cwd=f"{work}/src", env=env, check=True)
        os.makedirs(os.path.dirname(kept), exist_ok=True)
        os.replace(f"{work}/target/debug/kithd", kept)
    except (OSError, subprocess.CalledProcessError) as e:
        return None, f"the kithd of {rev} does not build here: {e}"
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"e2e: built it in {time.monotonic() - began:.0f} s: {kept}", flush=True)
    return kept, None


def has(program, test):
    """Whether the test program has a test called `test`."""
    said = subprocess.run([program, "--list"], stdout=subprocess.PIPE, text=True, check=True).stdout
    return f"{test}: test" in said.splitlines()


def run(name, program, folder, must, env, reasons):
    """Run the target `name`: whether it passed. A skip of a test in `must` is a failure; `reasons`
    says more of why a test was skipped than the test knows."""
    _, _, before, args = TARGETS[name]
    args = args if "--test-threads" in args else ["--test-threads", str(THREADS), *args]
    ignored = ["--include-ignored"] if name in IGNORED else []
    log = os.path.join(ROOT, "target/e2e", f"{name}.txt")
    os.makedirs(os.path.dirname(log), exist_ok=True)
    began = time.monotonic()
    with open(log, "wb") as out:
        code = subprocess.run(
            [*before, program, *ignored, "--show-output", *args],
            cwd=folder,
            env={**os.environ, "KITH_E2E": "1", **env},
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
        ).returncode
    with open(log, encoding="utf-8", errors="replace") as said:
        text = said.read()
    took = time.monotonic() - began
    skipped = [(test, reasons.get(test, why)) for test, why in skips(text)]
    for test, why in skipped:
        print(f"SKIPPED {name}: {test}: {why}")
    ran = counts(text) if name not in PLAIN else (int(code == 0), int(code != 0))
    left_out = sorted({test for test, _ in skipped} & must)
    for test in left_out:
        print(f"{name}: {test} must run here, and was skipped")
    good = code == 0 and ran is not None and ran[0] > 0 and not left_out
    if ran is None:
        print(f"{name}: did not get to its end (exit {code}), {took:.0f} s")
    else:
        print(f"{name}: {ran[0]} passed ({len(skipped)} of them skipped or in part), {ran[1]} failed, {took:.0f} s", flush=True)
    if not good:
        print(failures(text))
        print(f"RED {name}: all it said is in {log}", flush=True)
    return good


def self_test():
    text = """
running 3 tests
test a ... ok
test b ... ok
successes:

---- a stdout ----
kithd: a line of its own that is skipped: no
skipped: no wg to ask the kernel with

---- b stdout ----
::warning title=SKIP::SKIP (not a pass): b: not root

successes:
    a
    b

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
"""
    assert skips(text) == [("a", "no wg to ask the kernel with"), ("b", "b: not root")], skips(text)
    assert counts(text) == (2, 0)
    again = "test result: ok. 1 passed; 0 failed; 0 ignored\ntest result: FAILED. 4 passed; 1 failed; 0 ignored\n"
    assert counts(again) == (4, 1) and counts("killed") is None
    assert failures("x\nfailures:\n\nwhy\nfailures:\n    a\n").strip().startswith("why")
    assert skips("skipped: said by a test run again\n") == [("?", "said by a test run again")]
    print("e2e: the self-test passed")


def main():
    ask = argparse.ArgumentParser(description="The opt-in tests (KITH_E2E=1).")
    ask.add_argument("targets", nargs="*", metavar="TARGET", help=f"of {', '.join(TARGETS)} (all, when none is named)")
    ask.add_argument("--release", action="store_true", help="the test beside the last release must run too")
    ask.add_argument("--older", metavar="REV", help="stand a build of REV beside this kithd, not the last release")
    ask.add_argument("--self-test", action="store_true")
    asked = ask.parse_args()
    if asked.self_test:
        return self_test()
    names = asked.targets or list(TARGETS)
    if unknown := [name for name in names if name not in TARGETS]:
        ask.error(f"no target {', '.join(unknown)} (there are {', '.join(TARGETS)})")
    began = time.monotonic()
    programs = built(names)
    print(f"e2e: built in {time.monotonic() - began:.0f} s", flush=True)
    env, reasons, must = {}, {}, MUST | ({OLDER} if asked.release else set())
    if "cluster" in names and has(programs[TARGETS["cluster"][:2]][0], OLDER):
        kithd, why = older(asked.older)
        env, reasons = ({"KITH_OLDER_KITHD": kithd}, {}) if kithd else ({}, {OLDER: why})
    began = time.monotonic()
    red = [name for name in names if not run(name, *programs[TARGETS[name][:2]], must, env, reasons)]
    took = time.monotonic() - began
    print(f"e2e: {len(names)} targets in {took:.0f} s" + (f", RED: {', '.join(red)}" if red else ", all green"))
    sys.exit(1 if red else 0)


if __name__ == "__main__":
    main()
