"""ci/bench.py --compare: the rows it prints, and the skip path where no runtime can run.

Nothing here starts a container: the rows are formatted from numbers made up for the test, and
the skip path runs bench.py with an empty PATH, so neither kithd nor docker can be found.
"""

import os
import subprocess
import sys
import tempfile

import bench

HERE = os.path.dirname(os.path.abspath(__file__))


def test_a_runtime_that_cannot_run_gets_its_reason_and_no_number():
    lines = bench.format_compare({"kith": "kithd is not built", "Docker": "no docker on PATH", "Kiri": "not installed"})
    row = next(line for line in lines if line.startswith("| Cached start"))
    cells = [c.strip() for c in row.strip("|").split("|")[1:]]
    assert cells == ["not run: kithd is not built", "not run: no docker on PATH", "not run: not installed"], cells


def test_a_runtime_that_failed_says_so_and_has_no_number():
    lines = bench.format_compare({"kith": "failed: lookup: exit 1", "Docker": "no docker on PATH", "Kiri": "not installed"})
    row = next(line for line in lines if line.startswith("| Service name lookup"))
    assert row.split("|")[2].strip() == "failed: lookup: exit 1", row


def test_a_measured_runtime_shows_the_middle_and_the_range_of_its_runs():
    measured = {
        "start": [0.030, 0.020, 0.050, 0.040, 0.030],
        "lookup": [0.010, 0.012, 0.011, 0.013, 0.009],
        "request": [0.100, 0.200, 0.150, 0.120, 0.130],
    }
    lines = bench.format_compare({"kith": measured, "Docker": "no docker on PATH", "Kiri": "not installed"})
    cells = {
        name: [c.strip() for c in next(line for line in lines if line.startswith(f"| {name}")).strip("|").split("|")[1:]]
        for name in ("Cached start", "Service name lookup", "One request")
    }
    assert cells["Cached start"][0] == "30 ms (20 to 50, 5 runs)", cells
    assert cells["Service name lookup"][0] == "11 ms (9 to 13, 5 runs)", cells
    assert cells["One request"][0] == "130 ms (100 to 200, 5 runs)", cells


def test_the_header_names_the_three_runtimes_and_says_what_each_row_times():
    lines = bench.format_compare({"kith": "x", "Docker": "x", "Kiri": "x"})
    assert lines[0] == "| | kith | Docker | Kiri |", lines
    assert any(line.startswith("| Cached start (") for line in lines), lines


def test_the_skip_path_runs_with_no_runtime_on_the_path():
    # PATH is empty: no docker, and no kithd built under the target folder given.
    with tempfile.TemporaryDirectory() as tmp:
        env = {"PATH": "", "CARGO_TARGET_DIR": tmp}
        run = subprocess.run([sys.executable, os.path.join(HERE, "bench.py"), "--compare"], capture_output=True, text=True, env=env)
    assert run.returncode == 0, run.stderr
    assert "not run: no docker on PATH" in run.stdout, run.stdout
    assert "not run: kithd is not built" in run.stdout, run.stdout
    assert "not run: not installed" in run.stdout, run.stdout
    # (The rows of a runtime that did not run carry no timing at all.)
    assert " ms" not in run.stdout and " s (" not in run.stdout, run.stdout
