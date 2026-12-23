#!/usr/bin/env python3
"""The opt-in tests (KITH_E2E=1): clusters of real kithds, containers, the README's first run.

    python3 ci/e2e.py               build and run them all: exit 1 when one fails
    python3 ci/e2e.py cluster e2e   only these targets (names as in TARGETS)
    python3 ci/e2e.py --release     before a release: no test beside an older kithd may be skipped
    python3 ci/e2e.py --older REV   that test beside a build of REV, not of the last release
    python3 ci/e2e.py --self-test   what is read from a test program's output

A plain `cargo test` leaves them out, and five were red for weeks with nobody told. A test that
cannot run here (no systemd user session, no user namespaces, a tool missing) passes and says
`skipped: WHY`, which cargo hides: each such line is printed here as `SKIPPED target: test: why`.
Nothing run at all is a failure. Each target's whole output is in target/e2e/.

They are built as a plain `cargo test` builds them (KITH_E2E is set only to run them), so this
rebuilds nothing a gate has just built. It needs the network (images), a cgroup of the user's
(a login's session or `systemd-run --user --scope`) and unprivileged user namespaces.

A cluster is upgraded node by node, so some tests stand an older kithd beside today's (`OLD` says
which: the last release's by its tag, vN..., or UNRELEASED while there is none, and builds of the
store formats around a change). Each is built here once and stays in ~/.cache/kith/older/COMMIT.
Where one cannot be, its test is skipped, and says why.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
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
# The tests of `cluster` that need an older kithd (where this checkout has them): what names it to the
# test, and the commit it is a build of (`--older REV` for the first).
OLDER = "an_older_kithd_stands_beside_newer_ones_through_an_upgrade_and_back"
OLD = {
    OLDER: ("KITH_OLDER_KITHD", lambda rev: released(rev)),
    "a_kithd_of_the_same_store_format_can_be_gone_back_to_after_the_upgrade": (
        "KITH_SAME_FORMAT_KITHD",
        lambda _: brought(format_of("HEAD")),
    ),
    "an_older_node_holds_back_what_it_cannot_read": ("KITHD_OLDER", lambda _: brought(10)),
}
# What stands for the last release while no release has a tag: the recorded base of the three-node
# rollout (T-1610), store format 4, so the oldest kithd an update is known to start from.
UNRELEASED = "c89074def1385c48fac84ffc0d2dca3f1c89ed2b"
CACHE = os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "kith/older")
BUILDING = "building-"
# The modules of crates/kithd/tests/common, which have tests of their own.
HELPERS = ("common::", "inside::")
# What must run where this is asked for: a skip of it is a failure (the page a newcomer follows first).
MUST = {"readme_first_run_is_what_happens"}


def skips(text):
    """[(test, why)] of each test in `text` (libtest's, with --show-output) that says it was skipped."""
    found, test = [], "?"
    for line in text.splitlines():
        if head := re.fullmatch(r"---- (\S+) stdout ----", line):
            test = head[1]
        elif said := re.match(r"SKIP ([a-z]\w+): (.+)", line):
            found.append((said[1], said[2]))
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


def left_out(text):
    """How many tests a test program in `text` was asked for and did not run: one that a test started
    again, too. (Anywhere in a line: tests beside each other write into one another's lines.)"""
    return sum(int(n) for n in re.findall(r"\b(\d+) ignored\b", text))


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


def released(rev):
    """(The commit `rev`, or the last release before this one, None), or (None, why there is none)."""
    # (From the parent: a commit that is a release itself stands beside the one before it.)
    rev = rev or git("describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "HEAD^") or UNRELEASED
    commit = git("rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")
    return commit, None if commit else f"{rev} is no commit here"


def format_of(commit):
    """The last store format a kithd of `commit` reads (`kith_store::FORMAT`)."""
    said = git("grep", "-h", "^pub const FORMAT: u32 = ", commit, "--", "crates/kith-store/src") or ""
    found = re.search(r"= (\d+);", said)
    return int(found[1]) if found else None


def brought(number):
    """The commit that brought store format `number`, as `released`."""
    line = "^pub const FORMAT: u32 = "
    changed = (git("log", "--format=%H", f"-G{line}", "HEAD", "--", "crates/kith-store/src") or "").split()
    # (The newest that did: branches gave one number to two formats before they met, and the later stood.)
    for commit in changed:
        if format_of(commit) == number and format_of(f"{commit}^") != number:
            if commit == git("rev-parse", "HEAD"):
                return None, f"this very commit brought store format {number}: no older kithd reads it"
            return commit, None
    return None, f"no commit here brought store format {number}"


def older(commit):
    """(The kithd of `commit`, None), or (None, why it cannot be had)."""
    kept = os.path.join(CACHE, commit, "kithd")
    if os.path.exists(kept):
        return kept, None
    began = time.monotonic()
    print(f"e2e: building the kithd of {commit[:8]} (store format {format_of(commit)}), once", flush=True)
    # (A folder of this process, renamed when whole: another run may build the same.)
    os.makedirs(CACHE, exist_ok=True)
    for name in os.listdir(CACHE):  # (Left by a run that was ended: none builds for six hours.)
        left = os.path.join(CACHE, name)
        if name.startswith(BUILDING) and time.time() - os.path.getmtime(left) > 6 * 3600:
            shutil.rmtree(left, ignore_errors=True)
    work = tempfile.mkdtemp(prefix=BUILDING, dir=CACHE)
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
        return None, f"the kithd of {commit[:8]} does not build here: {e}"
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"e2e: built it in {time.monotonic() - began:.0f} s: {kept}", flush=True)
    return kept, None


def has(program, *asked):
    """How many tests of the program the arguments `asked` name (a part of a name, or `--exact NAME`)."""
    said = subprocess.run([program, "--list", *asked], stdout=subprocess.PIPE, text=True, check=True).stdout
    return sum(line.endswith(": test") for line in said.splitlines())


def olds(program, rev):
    """What the tests of `cluster` that need an older kithd are told, and {test: why} of those that
    cannot have theirs."""
    env, without = {}, {}
    for test, (variable, commit) in OLD.items():
        if variable in os.environ or not has(program, "--exact", test):
            continue
        commit, why = commit(rev)
        kithd, why = older(commit) if commit else (None, why)
        if kithd:
            env[variable] = kithd
        else:
            without[test] = why
        if kithd and test == OLDER:
            env["KITH_OLDER_FORMAT"] = str(format_of(commit))
    return env, without


def run(name, program, folder, must, env, without):
    """Run the target `name`: whether it passed. A skip of a test in `must` is a failure. `without`:
    the tests left out, and why."""
    _, _, before, args = TARGETS[name]
    args = args if "--test-threads" in args else ["--test-threads", str(THREADS), *args]
    ignored = ["--include-ignored"] if name in IGNORED else []
    parts = [part for part in args if re.match("[a-z]", part)]
    lost = [part for part in parts if not has(program, part)]
    # (The tests of what the test files share say nothing of kith.)
    helpers = 0 if parts or name in PLAIN else has(program, *HELPERS)
    log = os.path.join(ROOT, "target/e2e", f"{name}.txt")
    os.makedirs(os.path.dirname(log), exist_ok=True)
    began = time.monotonic()
    with open(log, "wb") as out:
        code = subprocess.run(
            [*before, program, *ignored, *(arg for test in without for arg in ("--skip", test)), "--show-output", *args],
            cwd=folder,
            env={**os.environ, "KITH_E2E": "1", **env},
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
        ).returncode
    with open(log, encoding="utf-8", errors="replace") as said:
        text = said.read()
    took = time.monotonic() - began
    skipped = [*skips(text), *without.items()]
    for test, why in skipped:
        print(f"SKIPPED {name}: {test}: {why}")
    ran = counts(text) if name not in PLAIN else (int(code == 0), int(code != 0))
    why = [f"{test} must run here, and was skipped" for test in sorted({test for test, _ in skipped} & must)]
    why += [f"no test is called `{part}` any more" for part in lost]
    if missed := left_out(text):
        why.append(f"{missed} tests were asked for and not run (`ignored`)")
    if ran is not None and ran[0] + ran[1] + len(without) - helpers <= len({test for test, _ in skipped if not test.startswith(HELPERS)}):
        why.append("nothing was tested")
    good = code == 0 and ran is not None and not why
    for said in why:
        print(f"{name}: {said}")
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
    assert skips("SKIP mesh_lan: no namespaces\n") == [("mesh_lan", "no namespaces")]
    # A test that starts itself again, and the second run leaves it out: nine passed so, with nothing run.
    inner = "test a ... ignored, set KITH_E2E=1\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured\n"
    assert left_out(inner + text) == 1 and left_out(text) == 0
    print("e2e: the self-test passed")


def main():
    ask = argparse.ArgumentParser(description="The opt-in tests (KITH_E2E=1).")
    ask.add_argument("targets", nargs="*", metavar="TARGET", help=f"of {', '.join(TARGETS)} (all, when none is named)")
    ask.add_argument("--release", action="store_true", help="no test beside an older kithd may be skipped")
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
    cluster = programs[TARGETS["cluster"][:2]][0] if "cluster" in names else None
    here = {test for test in OLD if cluster and has(cluster, "--exact", test)}
    must = MUST | (here if asked.release else set())
    env, without = olds(cluster, asked.older) if cluster else ({}, {})
    began = time.monotonic()
    red = [name for name in names if not run(name, *programs[TARGETS[name][:2]], must, env, without if name == "cluster" else {})]
    took = time.monotonic() - began
    print(f"e2e: {len(names)} targets in {took:.0f} s" + (f", RED: {', '.join(red)}" if red else ", all green"))
    sys.exit(1 if red else 0)


if __name__ == "__main__":
    main()
