"""Test the size evidence line on a build that reuses its output path."""

from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("size_change.py").resolve()


class SizeChange(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="size test ")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.binary = self.root / "kithd"

    def build(self, count):
        # A local command with a space in the path, like a checkout in a user's home.
        code = "from pathlib import Path; import sys; p=Path(sys.argv[1]); " \
               f"p.write_bytes(bytes({count})); print(p.parent)"
        return shlex.join([sys.executable, "-c", code, str(self.binary)])

    def measure(self, before, after):
        return subprocess.run([sys.executable, SCRIPT, "kithd", before, after],
                              cwd=self.root, capture_output=True, text=True)

    def test_reused_path_is_measured_before_the_second_build(self):
        for old, new in [(15, 8), (12, 18), (7, 7)]:
            with self.subTest(old=old, new=new):
                result = self.measure(self.build(old), self.build(new))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f"kithd bytes before {old} after {new} change {new-old:+d}\n")
                self.assertEqual(self.binary.stat().st_size, new)

    def test_first_failure_stops_the_second_build(self):
        failure = shlex.join([sys.executable, "-c", "raise SystemExit(1)"])
        result = self.measure(failure, self.build(8))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertFalse(self.binary.exists())

    def test_no_number_from_an_old_file_when_the_second_build_fails(self):
        for code in ["raise SystemExit(1)", "print('missing')", "print('.\\n.')", "print('')"]:
            with self.subTest(code=code):
                result = self.measure(self.build(15), shlex.join([sys.executable, "-c", code]))
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertEqual(self.binary.stat().st_size, 15)


if __name__ == "__main__":
    unittest.main()
