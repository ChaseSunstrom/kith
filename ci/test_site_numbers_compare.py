"""ci/site_numbers.py's reader of ci/compare.txt: a stamp that never came ("-") is skipped, and the
boot's loader and init are kept to the places the page shows them in (not whole seconds)."""

import importlib.util
import os
import pathlib

HERE = os.path.dirname(os.path.abspath(__file__))


def load():
    spec = importlib.util.spec_from_file_location("site_numbers", os.path.join(HERE, "site_numbers.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def compared_of(tmp_path, monkeypatch, raw_lines):
    site = load()
    (tmp_path / "ci").mkdir()
    text = "kith 1.0.0 beside k3s v1.37.2+k3s1 (on Alpine: x):\n\n    " + "\n    ".join(raw_lines) + "\n"
    (tmp_path / "ci" / "compare.txt").write_text(text)
    monkeypatch.setattr(site, "ROOT", pathlib.Path(tmp_path))
    return site.compared()


def test_a_missing_stamp_is_skipped_and_the_others_are_kept(tmp_path, monkeypatch):
    got = compared_of(tmp_path, monkeypatch, [
        "kith default control=66 boot=2.512 ready=2.601 loader=- init=1.5 disk=248",
        "kith default control=67 boot=2.4 ready=2.5 loader=0.9 init=1.5 disk=248",
    ])
    assert got["cmp.kith.loader"] == 0.9, got
    assert got["cmp.kith.init"] == 1.5, got
    assert got["cmp.kith.ready"] == 2.6, got
    assert got["cmp.runs"] == 2, got


def test_a_stamp_missing_in_every_run_is_not_a_number(tmp_path, monkeypatch):
    got = compared_of(tmp_path, monkeypatch, ["kith default control=66 boot=2.5 ready=2.6 loader=- init=-"])
    assert "cmp.kith.loader" not in got and "cmp.kith.init" not in got, got
    assert got["cmp.kith.ready"] == 2.6, got


def test_k3s_with_wireguard_is_not_read_as_k3s(tmp_path, monkeypatch):
    got = compared_of(tmp_path, monkeypatch, [
        "kith default control=66 kept=26682",
        "k3s default control=1030 kept=24081",
        "k3s-wg default control=1040 kept=17000",
    ])
    assert (got["cmp.kith.kept"], got["cmp.k3s.kept"], got["cmp.k3s-wg.kept"]) == (26682, 24081, 17000), got
