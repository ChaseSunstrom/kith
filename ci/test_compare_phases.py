"""ci/compare.sh's boot in phases: the table's rows, and the helper that stamps a serial-log line.

No KVM here: the table is run on a raw file written by hand, and the stamp helper is run on a
log that a background job writes to. The kith() path itself runs only in a real measurement.
"""

import os
import re
import shutil
import subprocess

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

KITH_ROW = "kith default control=66 worker=65 apply=0.034 lost=305.117 boot=3.700 ready=3.812 loader=0.900 init=1.500 disk=248 cpu=0.8 cpu2=0.8 scale=0.16 each=0.4 burst=0.16 roll=0.11 crash=0.02 job=0.07 rps=7236 p50=2 p99=8 kept=26682"
OLD_KITH_ROW = "kith default control=66 worker=65 apply=0.034 lost=305.117 boot=2.5 ready=2.6 disk=248 cpu=0.8 cpu2=0.8 scale=0.16 each=0.4 burst=0.16 roll=0.11 crash=0.02 job=0.07 rps=7236 p50=2 p99=8 kept=26682"
K3S_ROW = "k3s default control=1030 worker=474 apply=0.50 lost=350.0 before=233 ready=30.8 login=24.7 disk=1261 scale=2.72 each=11.9 burst=4.29 roll=1.33 crash=0.69 job=2.92 rps=6988 p50=3 p99=9 kept=24081"


def table_of(tmp_path, raw_lines):
    """Runs a copy of ci/compare.sh --table on `raw_lines` (written as the raw file); returns its output."""
    ci = tmp_path / "ci"
    ci.mkdir()
    shutil.copy(os.path.join(HERE, "compare.sh"), ci)
    shutil.copy(os.path.join(ROOT, "Cargo.toml"), tmp_path)
    raw = tmp_path / "raw.txt"
    raw.write_text("".join(line + "\n" for line in raw_lines))
    env = dict(os.environ, KITH_COMPARE_RAW=str(raw))
    run = subprocess.run(["sh", str(ci / "compare.sh"), "--table"], capture_output=True, text=True, env=env)
    assert run.returncode == 0, run.stderr
    return run.stdout


def row(out, name):
    """The table cells of the row whose name starts with `name` (kith, then k3s)."""
    for line in out.splitlines():
        if line.startswith(f"| {name}"):
            return [cell.strip() for cell in line.strip("|").split("|")[1:]]
    raise AssertionError(f"no row {name!r} in:\n{out}")


PHASES = [
    ("From switching a machine on to the kernel's first line", "firmware"),
    ("Then the kernel, until kithd is started as init", "kernel"),
    ("Then kithd, until its API answers", "kithd"),
    ("Then until the node is ready", "node"),
]


def seconds(cell):
    """The middle value of a cell such as `0.90 s (0.80 to 1.00, 3 runs)`."""
    match = re.match(r"([0-9.]+) s", cell)
    assert match, cell
    return float(match.group(1))


def test_the_boot_is_four_phases_that_add_up_to_ready(tmp_path):
    out = table_of(tmp_path, [KITH_ROW])
    got = {key: row(out, name) for name, key in PHASES}
    assert got["firmware"][0] == "0.90 s", got
    assert got["kernel"][0] == "0.60 s", got
    assert got["kithd"][0] == "2.20 s", got
    assert got["node"][0] == "0.11 s", got
    # (Per run they add up to ready: the same clock, each phase from the one before.)
    total = sum(seconds(got[key][0]) for _, key in PHASES)
    assert abs(total - 3.812) < 0.02, total


def test_a_k3s_row_and_an_old_kith_row_say_not_measured_for_the_phases(tmp_path):
    out = table_of(tmp_path, [OLD_KITH_ROW, K3S_ROW])
    for name, key in PHASES[:3]:
        cells = row(out, name)
        assert cells[0] == "not measured", (key, cells)
        assert cells[1] == "not measured", (key, cells)
    # (A row from before the stamps still has boot and ready, so its node phase is measured.)
    assert row(out, "Then until the node is ready")[0] == "0.10 s", out
    assert seconds(row(out, "Then until the node is ready")[0]) > 0


def test_a_line_that_never_came_leaves_its_phase_and_the_one_before_unmeasured(tmp_path):
    # The kernel's line was not seen ("-"): the firmware phase and the kernel phase are not measured,
    # but kithd's phase (from init) and the node phase still are.
    line = KITH_ROW.replace("loader=0.900", "loader=-")
    out = table_of(tmp_path, [line])
    assert row(out, "From switching a machine on to the kernel's first line")[0] == "not measured", out
    assert row(out, "Then the kernel, until kithd is started as init")[0] == "not measured", out
    assert row(out, "Then kithd, until its API answers")[0] == "2.20 s", out


def test_the_stamp_helper_says_when_the_line_came(tmp_path):
    # The helper is taken out of compare.sh and run as it is: a line written 0.3 s later is stamped
    # about 0.3 s after the start (polled every 50 ms), in the same clock as `since`.
    text = open(os.path.join(HERE, "compare.sh")).read()
    since = re.search(r"^since\(\) \{.*\}.*$", text, re.M).group(0)
    seen = re.search(r"^seen\(\) \{.*?\n.*?^\}\n", text, re.M | re.S).group(0)
    log = tmp_path / "n1.log"
    log.write_text("")
    script = f"""
work={tmp_path}
{since}
{seen}
begun=$(date +%s.%N)
(sleep 0.3; echo 'Linux version 7.3.5 (builder)' >>"$work/n1.log") &
seen 'Linux version' "$begun"
"""
    run = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    stamp = float(run.stdout.strip())
    assert 0.25 <= stamp <= 0.9, run.stdout
