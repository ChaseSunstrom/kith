"""ci/quiet.py: when it runs, when it refuses, and what it makes of the runs. No machine is started: each
checkout's ci/compare.sh here is a stand-in that writes one row."""

import os
import re
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import quiet  # noqa: E402

# Each run says 100 more than the one before it (a counter both checkouts share).
COMPARE = """#!/bin/sh
echo "$PWD $* $KITH_COMPARE_ONLY" >>"$FAKE/calls"
n=$(wc -l <"$FAKE/calls")
[ "$n" != "${FAIL_AT:-0}" ] || exit 3
echo "kith tried rps=$((n * 100)) kept=$((n * 1000)) p50=2 far_kept=-" >>"$KITH_COMPARE_RAW"
"""


def checkouts(tmp_path):
    for side in ("before", "after"):
        (tmp_path / side / "ci").mkdir(parents=True)
        (tmp_path / side / "ci/compare.sh").write_text(COMPARE)
        shutil.copy(os.path.join(HERE, "quiet.py"), tmp_path / side / "ci")
        git = ["git", "-C", str(tmp_path / side), "-c", "user.name=t", "-c", "user.email=t"]
        subprocess.run([*git, "init", "-q"], check=True)
        subprocess.run([*git, "add", "."], check=True)
        subprocess.run([*git, "commit", "-q", "-m", side], check=True)
    (tmp_path / "after/ci/links.txt").write_text("old\n")
    return tmp_path / "before", tmp_path / "after"


def started(tmp_path, after, *args, **env):
    return subprocess.run([sys.executable, str(after / "ci/quiet.py"), *args], capture_output=True, text=True,
                          env={**os.environ, "FAKE": str(tmp_path), **env})


def test_links_runs_both_checkouts_in_turn_and_writes_the_medians(tmp_path):
    before, after = checkouts(tmp_path)
    run = started(tmp_path, after, "--load", "1e9", "--before", str(before), "links")
    assert run.returncode == 0, run.stderr
    calls = (tmp_path / "calls").read_text().splitlines()
    assert [os.path.basename(call.split()[0]) for call in calls] == ["before", "after"] * 3, calls
    assert all(call.endswith("--only kith --runs 1 web,where") for call in calls), calls
    text = (after / "ci/links.txt").read_text()
    # (before ran 1st, 3rd and 5th; after 2nd, 4th and 6th.)
    rows = {tuple(line.split()[:2]): line.split()[2] for line in text.splitlines() if not line.startswith("#")}
    assert rows == {("before", "rps"): "300", ("after", "rps"): "400", ("before", "kept"): "3000", ("after", "kept"): "4000"}, text
    assert len(re.findall(r"^# run: (?:before|after) load=[\d.]+ rps=", text, re.M)) == 6, text


def test_a_busy_machine_runs_nothing_and_keeps_the_old_file(tmp_path):
    before, after = checkouts(tmp_path)
    run = started(tmp_path, after, "--load", "0", "--before", str(before), "links")
    assert run.returncode == 75, (run.returncode, run.stderr)
    assert not (tmp_path / "calls").exists() and (after / "ci/links.txt").read_text() == "old\n"
    assert "not run" in (after / "target/quiet.log").read_text()


def test_a_run_that_fails_ends_it_with_its_status_and_keeps_the_old_file(tmp_path):
    before, after = checkouts(tmp_path)
    run = started(tmp_path, after, "--load", "1e9", "--before", str(before), "links", FAIL_AT="4")
    assert run.returncode == 3, (run.returncode, run.stderr)
    assert len((tmp_path / "calls").read_text().splitlines()) == 4
    assert (after / "ci/links.txt").read_text() == "old\n"


def test_before_is_another_checkout(tmp_path):
    before, after = checkouts(tmp_path)
    for args in (["links"], ["--before", str(after), "links"], ["--before", str(tmp_path), "links"]):
        run = started(tmp_path, after, "--load", "1e9", *args)
        assert run.returncode == 1 and "--before" in run.stderr, (args, run.stderr)
    assert not (tmp_path / "calls").exists()


def test_it_waits_for_the_load_to_go_down_and_no_longer_than_told():
    loads, slept = iter([9.0, 5.0, 3.5]), []
    assert quiet.quiet(4, 5, lambda: next(loads), slept.append) == 3.5
    assert slept == [10, 10]
    slept.clear()
    assert quiet.quiet(4, 1, lambda: 9.0, slept.append) is None
    assert sum(slept) == 60
    slept.clear()
    assert quiet.quiet(4, 0, lambda: 4.0, slept.append) is None and slept == []


def test_a_row_of_a_whole_comparison_is_no_row_of_a_try():
    with pytest.raises(ValueError):
        quiet.numbers("kith default rps=1")


def test_an_unknown_job_runs_nothing(tmp_path):
    _, after = checkouts(tmp_path)
    run = started(tmp_path, after, "--load", "1e9", "times", "stress-9")
    assert run.returncode == 2 and "stress-9" in run.stderr, run.stderr


def test_every_command_is_one_that_ci_has():
    for name, (_, argv) in quiet.JOBS.items():
        if argv:
            assert os.path.exists(os.path.join(quiet.ROOT, argv[1])), name
            said = open(os.path.join(quiet.ROOT, argv[1])).read()
            assert all(arg in said for arg in argv[2:] if arg.startswith("--")), name
