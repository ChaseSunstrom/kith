"""Check the OS build cache with a local source and no network."""

import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest


FETCH = Path(__file__).resolve().parents[1] / "os/fetch.sh"


class Fetch(unittest.TestCase):
    def test_only_verified_bytes_replace_a_cached_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "download"
            cached = Path(tmp) / "cached"
            cached.write_bytes(b"previous")
            digest = hashlib.sha256(b"expected").hexdigest()
            command = ["sh", FETCH, source.as_uri(), digest, cached]

            source.write_bytes(b"wrong")
            refused = subprocess.run(command, capture_output=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(b"not the file pinned", refused.stderr)
            self.assertEqual(cached.read_bytes(), b"previous")

            source.write_bytes(b"expected")
            subprocess.run(command, check=True, capture_output=True)
            self.assertEqual(cached.read_bytes(), b"expected")
            source.unlink()
            subprocess.run(command, check=True, capture_output=True)
            self.assertEqual(cached.read_bytes(), b"expected")


if __name__ == "__main__":
    unittest.main()
