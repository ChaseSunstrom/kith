"""The stress adapter's exits, as a fake api answers them: python3 ci/test_stress_workloads.py"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import stress_workloads as sw  # noqa: E402

LINES = tuple(f"MemAvailable: 1000 kB cpu {10 * i} 0 20 {30 + 5 * i} 0 0 0 0" for i in range(4))  # (the ticks go up)
SAID = "MemAvailable: 2097152 kB 2/120 80 10"


class Fake:
    nodes = ["k1", "k2", "k3"]

    def __init__(self, lines=LINES, fail=None):
        self.lines, self.fail = list(lines), fail

    def reader(self, name, command):
        pass

    def readers_ready(self, name):
        return 3

    def read(self, node, lines):
        return self.lines[-lines:] if self.lines else []

    def workload(self, name, replicas, **more):
        return {}

    def apply(self, documents):
        if self.fail:
            raise self.fail

    def reader_said(self, node, name):
        return SAID

    def probe(self):
        return 0, b"refused"

    def running(self, node):
        return None


class Pods(Fake):
    def running(self, node):
        return 3, 2


def test_an_empty_reader_is_a_limit():
    try:
        sw.used(Fake(lines=[]))
    except sw.Limit as e:
        assert "k1" in str(e), e
        return
    raise AssertionError("an empty reader did not raise a Limit")


def test_an_error_is_the_rows_cause():
    out = sw.run(Fake(fail=ValueError("boom")), "k3s", {})
    assert out["limit"] == "the adapter failed: ValueError: boom", out
    assert out["where"].startswith("api: "), out


def test_a_limit_keeps_its_nodes_when_they_cannot_be_read():
    class Broken(Fake):
        def probe(self):
            raise RuntimeError("no answer")

    out = sw.run(Broken(fail=sw.Limit("the test")), "k3s", {})
    assert out["limit"] == "the test", out
    assert out["where"].startswith("nodes not read: RuntimeError"), out


def test_a_refusal_is_still_a_limit():
    out = sw.run(Fake(fail=SystemExit("HTTP 422")), "k3s", {})
    assert out["limit"] == "the node refused: HTTP 422", out


def test_a_node_says_its_pods():
    assert "pods=3 (running 2)" in sw.say(Pods(), "k1"), sw.say(Pods(), "k1")


class Silent(Fake):
    def reader_said(self, node, name):
        return "log HTTP 0"


def test_a_silent_reader_says_why():
    assert "no answer (log HTTP 0)" in sw.say(Silent(), "k1"), sw.say(Silent(), "k1")


def test_a_row_is_one_line():
    line = sw.row({"size": 100, "nodes": 1, "mem_mb": "2048", "limit": "x\ny", "where": "a\nb", "system": "k3s", "max_pods": "110"})
    assert "\n" not in line and line.endswith("k3s max_pods=110"), line


def only_block(text, nth):
    """The KITH_COMPARE_ONLY block of compare.sh, from its `if` to the `fi` at its own indent: kith's is the first, k3s's the second."""
    lines = text.splitlines(keepends=True)
    start = [i for i, line in enumerate(lines) if line == '    if [ -n "${KITH_COMPARE_ONLY:-}" ]; then\n'][nth]
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "    fi\n")
    return "".join(lines[start:end + 1])


def run_block(block, raw, **values):
    """Runs the block as a function, as compare.sh does, with its raw file and the row it is given; `bash -O xpg_echo`
    makes echo read \\n as a newline, as dash's echo does (dash is not installed here)."""
    script = "note() { :; }\nf() {\n" + block + "}\nf\n"
    env = {**os.environ, **values, "raw": raw, "KITH_COMPARE_ONLY": "1"}
    subprocess.run(["bash", "-O", "xpg_echo", "-c", script], env=env, check=True)


def test_the_compare_only_rows_are_one_raw_line_each():
    # Both blocks write the row with printf: a JSON limit's \n escape must stay two characters in the raw file.
    compare = open(os.path.join(HERE, "compare.sh")).read()
    out = sw.run(Fake(fail=ValueError("a\nb")), "k3s", {})
    # (k3s-wg runs the k3s block, under its own label: compare.sh sets `label` before it.)
    blocks = ((0, "said", "kith"), (1, "more", "k3s"), (1, "more", "k3s-wg"))
    for nth, var, label in blocks:
        prefix = f"{label} tried "
        with tempfile.TemporaryDirectory() as tmp:
            raw = os.path.join(tmp, "raw")
            run_block(only_block(compare, nth), raw, label=label, **{var: json.dumps(out)})
            with open(raw) as f:
                lines = f.read().splitlines()
        assert len(lines) == 1 and lines[0].startswith(prefix) and json.loads(lines[0][len(prefix):]) == out, (prefix, lines)


def test_a_newline_in_the_limit_is_one_raw_line():
    out = sw.run(Fake(fail=ValueError("a\nb")), "k3s", {})
    got = subprocess.run(["sh", "-c", 'printf "%s\\n" "k3s tried $1"', "sh", json.dumps(out)], capture_output=True, text=True).stdout
    assert got.count("\n") == 1 and json.loads(got[len("k3s tried "):]) == out, got


def test_a_pipe_in_the_limit_is_not_a_section():
    line = sw.row({"size": 100, "nodes": 1, "mem_mb": "2048", "limit": "x | y", "where": "a", "system": "k3s", "max_pods": "110"})
    assert line.count(" | ") == 1 and "x / y" in line, line


def stress_sh(compare, tmp):
    """Runs a copy of ci/stress.sh whose compare.sh is `compare`; returns its exit status and the row it wrote."""
    ci = os.path.join(tmp, "ci")
    os.mkdir(ci)
    for name in ("stress.sh", "stress_workloads.py", "compare_workloads.py"):
        shutil.copy(os.path.join(HERE, name), ci)
    with open(os.path.join(ci, "compare.sh"), "w") as f:
        f.write(compare)
    out = os.path.join(tmp, "out.txt")
    run = subprocess.run(["sh", os.path.join(ci, "stress.sh"), "--system", "k3s", "--sizes", "100", "--nodes", "1", "--out", out],
                         capture_output=True, text=True)
    with open(out) as f:
        return run.returncode, f.read().splitlines()[-1]


def test_a_failure_before_the_adapter_names_its_step():
    compare = 'echo "Welcome to Alpine Linux" >&2\necho "compare.sh: FAIL: the memory readers did not all run" >&2\nexit 1\n'
    with tempfile.TemporaryDirectory() as tmp:
        status, row = stress_sh(compare, tmp)
    assert status == 1 and row.startswith("100 1 2048 limit no readings: the memory readers did not all run | "), row


def test_a_row_that_does_not_parse_is_a_limit_row():
    compare = r'''printf '%s\n' 'k3s tried {"limit": "cut' >>"$KITH_COMPARE_RAW"
'''
    with tempfile.TemporaryDirectory() as tmp:
        status, row = stress_sh(compare, tmp)
    assert status == 1 and row.startswith("100 1 2048 limit the adapter's row did not parse: "), row


def nested_sh(vm, tmp):
    """Runs a copy of ci/stress.sh --nested whose vm.sh is `vm`; returns its exit status and every line it wrote to the file."""
    ci = os.path.join(tmp, "ci")
    os.mkdir(ci)
    for name in ("stress.sh", "stress_workloads.py", "compare_workloads.py"):
        shutil.copy(os.path.join(HERE, name), ci)
    with open(os.path.join(ci, "vm.sh"), "w") as f:
        f.write(vm)
    out = os.path.join(tmp, "out.txt")
    run = subprocess.run(["sh", os.path.join(ci, "stress.sh"), "--nested", "--out", out], capture_output=True, text=True)
    with open(out) as f:
        return run.returncode, f.read().splitlines()


def test_nested_keeps_the_rows_of_a_run_that_failed():
    vm = 'printf "nested defaults | user namespace: refused\\nnested smallest opening: none\\n" >>"$KITH_NESTED_OUT"\nexit 1\n'
    with tempfile.TemporaryDirectory() as tmp:
        status, lines = nested_sh(vm, tmp)
    assert status == 1 and lines[-2:] == ["nested defaults | user namespace: refused", "nested smallest opening: none"], (status, lines)
    assert lines[0].startswith("# size nodes"), lines


def test_nested_on_a_machine_that_cannot_run_it_writes_no_row():
    with tempfile.TemporaryDirectory() as tmp:
        status, lines = nested_sh("exit 77\n", tmp)
    assert status == 77 and not any(line.startswith("nested ") for line in lines), (status, lines)


def test_nested_when_vm_sh_skips_with_status_0_is_77():
    with tempfile.TemporaryDirectory() as tmp:
        status, lines = nested_sh("echo skipped: no kvm\nexit 0\n", tmp)
    assert status == 77 and not any(line.startswith("nested ") for line in lines), (status, lines)


class Steps:
    """An api whose inventory moves on one state per call: the last state once they run out."""

    def __init__(self, states):
        self.states, self.calls = states, 0

    def inventory(self):
        self.calls += 1
        return self.states[min(self.calls, len(self.states)) - 1]


def inventory_of(names, backends, ready):
    return [{"kind": "Service", "metadata": {"name": n}, "status": {"backends": backends[n]}} for n in names] + \
        [{"kind": "Workload", "metadata": {"name": n}, "status": {"ready": ready[n]}} for n in names]


def test_backends_becoming_ready_one_by_one_do_not_stall_the_services_wait():
    # Three Services of three replicas: each replica, then each backend, becomes ready in turn. No Service is
    # complete until its last backend is, so only the progress counts moving; a stall limit shorter than the
    # whole run must not stop it.
    names = ["web0", "web1", "web2"]
    backends, ready, states = {n: 0 for n in names}, {n: 0 for n in names}, []
    states.append(inventory_of(names, backends, ready))
    for n in names:
        for _ in range(3):
            ready[n] += 1
            states.append(inventory_of(names, backends, ready))
        for _ in range(3):
            backends[n] += 1
            states.append(inventory_of(names, backends, ready))
    api = Steps(states)
    seconds = sw.wait("the Services to have their three backends", lambda: sw.services(api, names), 3, stall=0.2, every=0.05)
    assert api.calls == len(states) and seconds > 0.2, (api.calls, seconds)


def test_nothing_moving_is_still_a_limit():
    names = ["web0", "web1", "web2"]
    still = inventory_of(names, {n: 1 for n in names}, {n: 1 for n in names})
    try:
        sw.wait("the Services to have their three backends", lambda: sw.services(Steps([still]), names), 3, stall=0.2, every=0.05)
    except sw.Limit as stop:
        assert str(stop).startswith("the Services to have their three backends: 0 of 3 after "), str(stop)
        return
    raise AssertionError("a wait with nothing moving did not stop")


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            test()
            print(f"ok {name}")
