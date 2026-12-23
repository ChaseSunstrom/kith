"""The look before a push (ci/publish_check.py): that it finds what it says it finds, in the files, in a commit
that a later one took back, in a message; that it never says clean when it could not look; and that the files
of this checkout are clean."""

import contextlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path

import publish_check

# Made up, and in two halves: whole, this file would be the first thing the check finds.
SAMPLES = {
    "a private key": "-----BEGIN PRIVATE " + "KEY-----\\nMC4CAQAwBQYDK2VwBCIEIA",
    "a token": "ghp" + "_" + "a1B2" * 9,
    "a Google key": "AI" + "za" + "x" * 35,
    "an AWS key": "AK" + "IA" + "Q" * 16,
    "a home folder": "/ho" + "me/somebody/kith",
    "a mail address": "somebody@" + "mail.com",
    "a LAN address": "192.168." + "93.20",
    "a password in an address": "https://me:hunter2" + "@git.somewhere.io/x",
}
FINE = ["AKIAIOSFODNN7EXAMPLE", "/home/dev/x", "a@example.com", "git@github.com", "192.168.1.20", "pkg@1.2.3",
        "https://u:pass@example.org/x", "-----BEGIN PRIVATE " + "KEY-----", "docs/notes/x.md"]


class Repository(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="publish check ")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "one@example.com")
        self.git("config", "user.name", "one")
        self.commit("public", a="hello\n")
        self.git("branch", "public")
        self.addCleanup(setattr, publish_check, "ROOT", publish_check.ROOT)
        publish_check.ROOT = self.root
        self.words = self.root.parent / f"{self.root.name} words"
        self.words.write_text("# mine\nmybox\n")
        self.addCleanup(self.words.unlink)

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)

    def commit(self, message, **files):
        for name, text in files.items():
            (self.root / name).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)

    def check(self, *args):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            code = publish_check.main(["--base", "public", *args])
        return code, said.getvalue()

    def looked(self, *args):
        return self.check("--words", str(self.words), *args)

    def test_nothing_to_find(self):
        self.commit("more", a="hello\n" + "\n".join(FINE) + "\n")
        self.assertEqual(self.looked()[0], 0, self.looked()[1])

    def test_each_shape_is_found_and_never_printed(self):
        for what, sample in SAMPLES.items():
            with self.subTest(what):
                self.commit("add", a=f"x = '{sample}'\n")
                code, said = self.looked("--tree")
                self.assertEqual(code, 1, said)
                self.assertIn(f"a:1: {what}: ", said)
                self.assertNotIn(sample[4:], said.replace(what, ""))

    def test_a_pointer_to_a_file_only_the_writer_has_counts_in_the_files_alone(self):
        self.commit("add", a="open: AND" + "ON.md, no" + "tes/K-38.md\n")
        self.assertEqual(self.looked()[1].count("a file only you have"), 2)
        self.commit("take back", a="hello\n")
        self.assertEqual(self.looked()[0], 0)

    def test_what_a_later_commit_took_back_still_goes_out(self):
        self.commit("add", a=SAMPLES["a token"])
        self.commit("take back", a="hello\n")
        self.assertEqual(self.looked("--tree")[0], 0)
        code, said = self.looked()
        self.assertEqual(code, 1)
        self.assertIn("a (in a commit, blob ", said)

    def test_a_private_word_in_a_message_a_file_and_a_name(self):
        for message, files in [("on MyBox", {}), ("x", {"b": "ssh mybox\n"}), ("y", {"mybox.txt": "\n"})]:
            with self.subTest(message):
                self.commit(message, **files)
                code, said = self.looked()
                self.assertEqual(code, 1)
                self.assertIn("a private word: my*(5)", said)
                self.git("reset", "-q", "--hard", "public")
        self.commit("mybox2 is another word")
        self.assertEqual(self.looked()[0], 0)

    def test_a_new_author_a_new_picture_and_a_file_with_no_place(self):
        self.git("config", "user.email", "two@" + "home.net")
        self.commit("theirs")
        self.assertIn("an author the base has not: tw*", self.looked()[1])
        self.git("reset", "-q", "--hard", "public")
        self.git("config", "user.email", "one@example.com")
        self.commit("picture", **{"p.png": "x"})
        self.assertEqual(self.looked()[0], 1)
        self.assertEqual(self.looked("--pictures-seen")[0], 0)
        self.commit("key", **{"db.key": "x"})
        self.assertIn("db.key: a file that has no place here", self.looked("--pictures-seen")[1])

    def test_it_never_says_clean_when_it_could_not_look(self):
        self.assertEqual(self.check()[0], 2, "no words, and nobody said that is meant")
        self.assertEqual(self.check("--no-words")[0], 0)
        self.assertEqual(self.looked("--tip", "no-such-branch")[0], 2)
        self.assertEqual(self.check("--words", str(self.root / "none"))[0], 2)
        self.words.write_text("# nothing yet\n")
        self.assertEqual(self.looked()[0], 2)
        self.words.write_text("mybox\n")
        self.git("checkout", "-q", "--orphan", "other")
        self.commit("elsewhere", a="hello\n")
        self.assertEqual(self.looked()[0], 2, "the base is no ancestor")


class ThisCheckout(unittest.TestCase):
    def test_the_files_are_clean(self):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            code = publish_check.main(["--tree"])
        self.assertEqual(code, 0, said.getvalue())


if __name__ == "__main__":
    unittest.main()
