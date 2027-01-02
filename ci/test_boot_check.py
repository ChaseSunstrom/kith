"""Exercise the pre-close check in a disposable repository, without booting guests."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


CHECK = Path(__file__).with_name("boot_check.py").resolve()
DRIVER = """\
set -eu
test "$1" = --test
echo "$2" >> runs
case "$2" in
    image)
        echo 'vm.sh: ok: blank state initialized once and kept, damaged state refused'
        echo 'vm.sh: ok: UEFI boot from the image, a verity root' ;;
    tpm)
        echo 'vm.sh: ok: a machine with its state encrypted, an update from a stick sealed nothing ahead' ;;
    *) exit 2 ;;
esac
"""


class BootCheck(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.git("init", "-q", "-b", "main")
        (self.root / "ci/vm").mkdir(parents=True)
        self.driver = self.root / "ci/vm.sh"
        self.driver.write_text(DRIVER)
        for name in ("netboot", "tests"):
            (self.root / f"ci/vm/{name}.sh").touch()
        self.commit()

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True)

    def commit(self):
        self.git("add", ".")
        self.git("-c", "user.name=test", "-c", "user.email=test.invalid",
                 "-c", "commit.gpgSign=false", "commit", "-qm", "test")

    def check(self, *args, success=True):
        runs = self.root / "runs"
        runs.unlink(missing_ok=True)
        result = subprocess.run([sys.executable, CHECK, *args], cwd=self.root, capture_output=True)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return runs.read_text().splitlines() if runs.exists() else []

    def test_tpm_staged_and_after_commit(self):
        (self.root / "ci/vm/netboot.sh").write_text("# stick update")
        self.git("add", "ci")
        self.assertEqual(self.check(), ["tpm"])
        (self.root / "runs").unlink()
        self.commit()
        self.assertEqual(self.check(), ["tpm"])

    def test_watchdog_unstaged_and_deleted(self):
        script = self.root / "ci/vm/tests.sh"
        script.write_text("# watchdog")
        self.assertEqual(self.check(), ["image"])
        script.unlink()
        self.assertEqual(self.check(), ["image"])

    def test_os_build_inputs_run_both_guests(self):
        # Keep the check on this worktree even if it overlooks an untracked input.
        (self.root / "note").touch()
        self.git("add", "note")
        (self.root / "os").mkdir()
        for name in ("build.sh", "kernel.sh", "media.sh", "fetch.sh"):
            path = self.root / "os" / name
            path.touch()
            self.assertCountEqual(self.check(), ["image", "tpm"], name)
            path.unlink()

    def test_shared_input_once_each_and_unrelated_edit(self):
        (self.root / "note").touch()
        self.git("add", "note")
        self.assertEqual(self.check(), [])
        self.driver.write_text(DRIVER + "# common boot code\n")
        (self.root / "ci/vm/tests.sh").unlink()
        self.assertCountEqual(self.check(), ["image", "tpm"])

    def test_check_whole_branch_including_production_sources(self):
        self.git("switch", "-qc", "topic")
        src = self.root / "crates/kithd/src"
        src.mkdir(parents=True)
        (src / "update.rs").touch()
        self.commit()
        (self.root / "note").touch()
        self.commit()
        self.assertEqual(self.check(), ["tpm"])
        (src / "init.rs").touch()
        self.git("add", "crates")
        self.assertCountEqual(self.check(), ["image", "tpm"])

    def test_skip_partial_or_failed_run_is_red(self):
        for case in ("tpm", "image"):
            for script in ("echo 'skipped: missing KVM'", "echo 'vm.sh: ok: booted'",
                           DRIVER + "exit 1\n"):
                with self.subTest(case=case, script=script):
                    self.driver.write_text(script)
                    self.check(case, success=False)


if __name__ == "__main__":
    unittest.main()
