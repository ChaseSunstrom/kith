#!/usr/bin/env python3
"""The measurements that need this machine to themselves, one command for a quiet hour.

    python3 ci/quiet.py --list
    python3 ci/quiet.py [--load 4] [--wait MINUTES] [--before DIR] JOB...

Before each run of a job the machine must be quiet: its 1-minute load under --load, read every
10 s for up to --wait minutes (default 0: now or not at all). If it does not get so, nothing
more is run and the exit is 75. What was measured before that is kept: each run writes its load
at the start and at the end to target/quiet.log. (The machines a run starts are load too, so
the load at its end says little on its own; the next run waits until it has gone down.)

`links` compares two checkouts: this one is `after`, and --before is another (a git worktree of
the commit before the change). Three runs each, in turn, so that a drift falls on both alike; it
writes ci/links.txt whole, only when all six are done. Every other job is one command of ci/,
which keeps its own rows. The first job that fails ends the run with its exit status.
"""
import argparse
import os
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# name -> (what it settles, the command in ROOT)
JOBS = {
    "compare": ("kith, k3s and k3s with WireGuard: ci/compare.txt (T-0326, T-0827, the boot's phases of T-1255)",
                ["sh", "ci/compare.sh"]),
    "stress-100": ("one node at 100 containers a second time: a stall or a limit (T-1487)",
                   ["sh", "ci/stress.sh", "--nodes", "1", "--sizes", "100"]),
    "stress-one": ("one node up to 3000 containers (T-0271)",
                   ["sh", "ci/stress.sh", "--nodes", "1", "--sizes", "300,1000,3000", "--memory", "4096"]),
    "stress-three": ("three nodes up to 3000 containers (T-0271)",
                     ["sh", "ci/stress.sh", "--nodes", "3", "--sizes", "300,1000,3000"]),
    "times": ("the time budgets, medians of five (T-0269)", ["python3", "ci/budgets.py", "--times"]),
    "links": ("the links between nodes before and after, three runs each (T-1447)", None),
}
LINKS = ["rps", "kept", "far_rps", "far_kept", "near_rps", "near_kept", "lan_rps", "lan_kept", "mesh_rps", "direct_rps"]


def load():
    return os.getloadavg()[0]


def quiet(limit, minutes, read=load, sleep=time.sleep):
    """The load once it is under `limit`, or None when it was not within `minutes`."""
    tries = int(minutes * 6) + 1
    for left in range(tries, 0, -1):
        now = read()
        if now < limit:
            return now
        if left > 1:
            sleep(10)
    return None


def numbers(line):
    """What a `kith tried rps=1 kept=2` row says, by name."""
    system, tried, *pairs = line.split()
    if (system, tried) != ("kith", "tried"):
        raise ValueError(f"not a row of a change tried out: {line.strip()}")
    return {name: float(value) for name, value in (pair.split("=") for pair in pairs) if value != "-"}


def links_text(runs, commits):
    """ci/links.txt from runs: [(side, load at the start, numbers)], and each side's commit."""
    out = ["# ci/quiet.py links: ci/compare.sh --only kith, KITH_COMPARE_ONLY=web,where, on the same machine in turn.",
           f"# before = {commits['before']}, after = {commits['after']}.",
           "# Lines: `before|after ROW median load`: the median of the runs, and of the 1-minute loads at their starts.",
           "# ROW: rps = a new connection each (3 web); kept = connections kept, 3 web (requests a second);",
           "# far_* = the far node's; near_*, lan_*, mesh_*, direct_* = the other paths. *_rps requests a second."]
    for side, at, said in runs:
        out.append(f"# run: {side} load={at:.2f} " + " ".join(f"{name}={said[name]:.0f}" for name in LINKS if name in said))
    for name in LINKS:
        for side in ("before", "after"):
            mine = [(at, said[name]) for which, at, said in runs if which == side and name in said]
            if mine:
                middle = statistics.median(value for _, value in mine)
                out.append(f"{side} {name} {middle:.0f} {statistics.median(at for at, _ in mine):.2f}")
    return "\n".join(out) + "\n"


def note(text):
    print(f"quiet.py: {text}", flush=True)
    os.makedirs(os.path.join(ROOT, "target"), exist_ok=True)
    with open(os.path.join(ROOT, "target/quiet.log"), "a") as log:
        log.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {text}\n")


def run(name, argv, where, args, env=None):
    """One run in `where`, started on a quiet machine: the load at its start. Exits when it is not quiet or fails."""
    at = quiet(args.load, args.wait)
    if at is None:
        note(f"{name}: not run, the load is {load():.2f} and not under {args.load}")
        sys.exit(75)
    code = subprocess.run(argv, cwd=where, env={**os.environ, **(env or {})}).returncode
    note(f"{name}: exit {code}, load {at:.2f} at the start and {load():.2f} at the end")
    if code:
        sys.exit(code)
    return at


def links(args):
    if not args.before or not os.path.exists(os.path.join(args.before, "ci/compare.sh")):
        sys.exit("quiet.py: links takes --before DIR, a checkout of the commit before the change")
    sides = {"before": os.path.abspath(args.before), "after": ROOT}
    if os.path.samefile(*sides.values()):
        sys.exit("quiet.py: --before is this checkout itself")
    commits = {side: subprocess.run(["git", "-C", where, "describe", "--always", "--dirty", "--abbrev=12", "--exclude=*"],
                                    check=True, capture_output=True, text=True).stdout.strip() for side, where in sides.items()}
    raw = os.path.join(ROOT, "target/links.raw")
    os.makedirs(os.path.dirname(raw), exist_ok=True)
    runs = []
    for nth in range(3):
        for side, where in sides.items():
            if os.path.exists(raw):
                os.remove(raw)
            at = run(f"links {side} {nth + 1}", ["sh", "ci/compare.sh", "--only", "kith", "--runs", "1"], where, args,
                     {"KITH_COMPARE_ONLY": "web,where", "KITH_COMPARE_RAW": raw})
            with open(raw) as rows:
                runs.append((side, at, numbers(rows.read().strip().splitlines()[-1])))
    with open(os.path.join(ROOT, "ci/links.txt"), "w") as out:
        out.write(links_text(runs, commits))


def main():
    parser = argparse.ArgumentParser(description="The measurements that need a quiet machine.")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--load", type=float, default=4.0)
    parser.add_argument("--wait", type=float, default=0.0, metavar="MINUTES")
    parser.add_argument("--before", metavar="DIR")
    parser.add_argument("jobs", nargs="*", metavar="JOB")
    args = parser.parse_args()
    if args.list:
        for name, (what, _) in JOBS.items():
            print(f"{name:13} {what}")
        return
    unknown = [name for name in args.jobs if name not in JOBS]
    if unknown or not args.jobs:
        parser.error(f"no job named {', '.join(unknown)} (--list has them)" if unknown else "name a job (--list has them)")
    for name in args.jobs:
        if name == "links":
            links(args)
        else:
            run(name, JOBS[name][1], ROOT, args)


if __name__ == "__main__":
    main()
