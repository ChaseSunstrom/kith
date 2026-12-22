"""ci/bench.py --compare: the rows it prints, and the skip path where no runtime can run.

Nothing here starts a container: the rows are formatted from numbers made up for the test, and
the skip path runs bench.py with an empty PATH, so neither kithd nor docker can be found.
"""

import os
import subprocess
import sys
import tempfile

import pytest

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


def test_the_server_and_the_client_are_pods_and_the_starts_are_not():
    server = bench.compare_workload("web", bench.COMPARE_SERVE, service_port=8080, pod=True)
    assert server.index("template:") < server.index("    pod: true\n") < server.index("containers:"), server
    assert "pod:" not in bench.compare_workload("start0", "sleep 600"), "a start is not a pod"


def test_the_server_writes_only_where_a_read_only_root_allows_it():
    assert "mkdir -p /tmp/www" in bench.COMPARE_SERVE and "-h /tmp/www" in bench.COMPARE_SERVE, bench.COMPARE_SERVE
    assert "/www/" not in bench.COMPARE_SERVE.replace("/tmp/www/", ""), bench.COMPARE_SERVE


def test_a_failure_is_one_line_with_its_last_stderr_line_and_no_bar():
    error = bench.subprocess.CalledProcessError(1, ["kith", "apply"], stderr="first | line\nthe last\n| bit\n")
    text = bench.reason(error)
    assert "\n" not in text and "|" not in text, repr(text)
    assert text.endswith(": / bit"), repr(text)


def test_a_lookup_must_print_the_address_of_the_name_asked_for():
    good = "Server:\t\t10.43.0.10\nAddress:\t10.43.0.10:53\n\nName:\tweb.default.kith\nAddress:\t10.43.12.5\n"
    check = bench.resolves_to("web.default.kith")
    assert check(good)
    assert not check(good.replace("Name:\tweb.default.kith", "Name:\tother.default.kith"))
    assert not check("Server:\t\t10.43.0.10\nAddress:\t10.43.0.10:53\n\n*** Can't find web.default.kith: No answer\n")
    assert not check("Name:\tweb.default.kith\nAddress:\tnot-an-address\n")
    assert bench.resolves_to("web")("Name:\tweb\nAddress 1: 172.18.0.2 web\n")


def test_a_start_row_survives_a_lookup_that_fails(tmp_path):
    # The rows of a runtime whose starts ran are kept when its lookup fails: a failure is its own row.
    results = {"kith": {"start": [0.03] * 5, "lookup": "failed: the lookup: exit 1", "request": "failed: the lookup: exit 1"}}
    lines = bench.format_compare({**results, "Docker": "no docker on PATH", "Kiri": "not installed"})
    start = next(line for line in lines if line.startswith("| Cached start"))
    assert start.split("|")[2].strip() == "30 ms (30 to 30, 5 runs)", start
    lookup = next(line for line in lines if line.startswith("| Service name lookup"))
    assert lookup.split("|")[2].strip() == "failed: the lookup: exit 1", lookup


def fake_kith(bins, kithd_makes_socket=True):
    """Stand-ins for kithd and kith: kith's apply writes a Workload's first output where kithd would,
    and records the apply, so the path kith_measure runs can be followed without a daemon."""
    os.makedirs(bins)
    with open(os.path.join(bins, "kithd"), "w") as f:
        f.write("#!/bin/sh\n" + ("touch \"$4\"\n" if kithd_makes_socket else "") + "exec sleep 600\n")
    with open(os.path.join(bins, "kith"), "w") as f:
        f.write(
            "#!/bin/sh\n"
            'dir=$(dirname "$2")\n'
            'case $3 in\n'
            'apply) name=$(basename "$5" .yaml); echo "$name" >>"$dir/applied.txt"; mkdir -p "$dir/state/logs"; '
            'echo up >"$dir/state/logs/w_default_${name}_0_main.out" ;;\n'
            "esac\n"
        )
    for name in ("kithd", "kith"):
        os.chmod(os.path.join(bins, name), 0o755)


@pytest.mark.skipif(os.geteuid() == 0, reason="as root kithd would run pods, which this checks for not running")
def test_kith_not_root_measures_the_starts_and_says_why_the_rest_did_not_run(tmp_path):
    bins = str(tmp_path / "bins")
    fake_kith(bins)
    work = tmp_path / "work"
    work.mkdir()
    got = bench.kith_measure(bins, str(work))
    applied = (work / "applied.txt").read_text().split()
    assert applied[0] == "warm" and applied[1:] == [f"start{i}" for i in range(5)], applied
    assert len(got["start"]) == 5 and all(t >= 0 for t in got["start"]), got
    for key in ("lookup", "request"):
        assert got[key].startswith("not run: ") and "root" in got[key], got


def test_a_kithd_that_never_makes_its_socket_is_given_up_on(tmp_path, monkeypatch):
    bins = str(tmp_path / "bins")
    fake_kith(bins, kithd_makes_socket=False)
    monkeypatch.setattr(bench, "SOCKET_WAIT", 1)
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(SystemExit) as stopped:
        bench.kith_measure(bins, str(work))
    assert "kithd made no socket" in str(stopped.value), stopped.value
