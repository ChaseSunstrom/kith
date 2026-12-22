"""The website's numbers check, on copies of the tree: python3 ci/test_site_numbers.py

Each test copies the crates, docs and ci folders into a temporary folder and runs the script
there, so a changed number is the only thing that differs from the tree it was written for.
"""

import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import types

ROOT = pathlib.Path(__file__).resolve().parent.parent

# What `ci/budgets.py` prints for a passing run, with kithd's budget written as an old one (13):
# the page's limit must come from the source (14.35), not from this line.
BUDGET_RUN = """ok   kith: binary size 2.91 MB (budget 3.20 MB)
ok   kith-remote: binary size 3.91 MB (budget 3.95 MB)
ok   kithd: binary size 12.01 MB (budget 13.00 MB)
ok   kithd: idle RSS 4.71 MB (budget 9.00 MB)
ok   kith apply: peak RSS 2.71 MB (budget 4.00 MB)
"""


def copy_tree(tmp):
    tmp = pathlib.Path(tmp)
    for name in ("ci", "docs", "crates"):
        shutil.copytree(ROOT / name, tmp / name, ignore=shutil.ignore_patterns("target"))
    for name in ("README.md", "Cargo.toml"):
        shutil.copy(ROOT / name, tmp / name)
    return tmp


def edit_numbers(tree, key, value):
    import json

    path = tree / "docs/numbers.json"
    numbers = json.loads(path.read_text())
    numbers[key] = value
    path.write_text(json.dumps(numbers, indent=1) + "\n")


def run_check(tree):
    return subprocess.run([sys.executable, str(tree / "ci/site_numbers.py"), "--check"], capture_output=True, text=True, cwd=tree)


def load(tree):
    """The script as a module of the copied tree, so its ROOT is that tree."""
    spec = importlib.util.spec_from_file_location("site_numbers", tree / "ci/site_numbers.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def with_budget_run(module, said):
    """Replaces the run of ci/budgets.py with its printed lines."""
    module.subprocess = types.SimpleNamespace(run=lambda *args, **kwargs: types.SimpleNamespace(stdout=said))


def test_check_fails_on_a_limit_that_budgets_py_does_not_set():
    with tempfile.TemporaryDirectory() as tmp:
        tree = copy_tree(tmp)
        edit_numbers(tree, "kithd.size.budget", 13)
        run = run_check(tree)
    assert run.returncode != 0 and "kithd.size.budget" in run.stderr, (run.returncode, run.stderr)


def test_check_fails_on_a_count_the_sources_do_not_give():
    with tempfile.TemporaryDirectory() as tmp:
        tree = copy_tree(tmp)
        edit_numbers(tree, "crates", 99)
        run = run_check(tree)
    assert run.returncode != 0 and "crates" in run.stderr, (run.returncode, run.stderr)


def test_check_does_not_judge_the_counts_that_change_with_every_commit():
    # A new line of Rust moves rust_lines and tests; the check must not hold the file to them.
    with tempfile.TemporaryDirectory() as tmp:
        tree = copy_tree(tmp)
        main = tree / "crates/kith-cli/src/main.rs"
        main.write_text(main.read_text() + "\n// one more line\n#[test]\nfn added() {}\n")
        run = run_check(tree)
    assert run.returncode == 0, run.stderr


def test_check_passes_on_the_numbers_the_script_writes():
    with tempfile.TemporaryDirectory() as tmp:
        tree = copy_tree(tmp)
        run = run_check(tree)
    assert run.returncode == 0, run.stderr


def test_a_limit_comes_from_budgets_py_not_from_the_run():
    with tempfile.TemporaryDirectory() as tmp:
        module = load(copy_tree(tmp))
        with_budget_run(module, BUDGET_RUN)
        n = module.measured({})
    assert n["kithd.size.budget"] == 14.35 and n["kith.size.budget"] == 3.2, (n["kithd.size.budget"], n["kith.size.budget"])
    assert n["kithd.size"] == 12.01 and n["kith.size"] == 2.91, (n["kithd.size"], n["kith.size"])


def test_a_budget_line_the_page_does_not_show_is_skipped():
    # kith-remote is budgeted in ci/budgets.py but not shown: its line used to raise a KeyError
    with tempfile.TemporaryDirectory() as tmp:
        module = load(copy_tree(tmp))
        with_budget_run(module, BUDGET_RUN)
        n = module.measured({})
    assert n["apply.peak"] == 2.71 and n["kithd.idle"] == 4.71, n


def test_a_shown_budget_line_that_is_missing_stops_the_run():
    with tempfile.TemporaryDirectory() as tmp:
        module = load(copy_tree(tmp))
        with_budget_run(module, BUDGET_RUN.replace("ok   kithd: idle RSS 4.71 MB (budget 9.00 MB)\n", ""))
        try:
            module.measured({})
        except SystemExit as stop:
            assert "kithd.idle" in str(stop.code), stop.code
            return
    raise AssertionError("a missing shown number did not stop the run")


def test_a_hyphenated_vm_test_counts_as_one_name():
    # ci/vm.sh's list of the names --test takes: modules-state is one test, not "modules" twice
    with tempfile.TemporaryDirectory() as tmp:
        tree = copy_tree(tmp)
        (tree / "ci/vm.sh").write_text("vm_test_known='\n    modules\n    modules-state\n    modules-state-update\n'\n")
        module = load(tree)
        n = module.measured({}, run=False)
    assert n["vm_tests"] == 3, n["vm_tests"]


def test_no_run_keeps_the_measured_values_and_their_date():
    with tempfile.TemporaryDirectory() as tmp:
        tree = copy_tree(tmp)
        module = load(tree)
        old = {"kithd.size": 12, "measured": "2026-11-17", "apply.peak": 2.71}
        n = module.measured(old, run=False)
    assert n["kithd.size"] == 12 and n["measured"] == "2026-11-17" and n["apply.peak"] == 2.71, n


if __name__ == "__main__":
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            test()
            print(f"ok {name}")
