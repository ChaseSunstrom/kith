"""The look before a push (ci/publish_check.py): that it finds what it says it finds, in the files, in a commit
that a later one took back, in a message, a name, a tag; that it prints none of it; that it never says clean
when it could not look; and that the files of this checkout are clean."""

import base64
import contextlib
import io
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import publish_check

# Made up, and in two halves: whole, this file would be the first thing the check finds.
BEGIN, END = "-----BEGIN {}PRIVATE " + "KEY-----", "-----END {}PRIVATE " + "KEY-----"
BODY = ["MIIBmadeup" + "QUJD" * 13 + "Qg", "bWFkZXVw" * 8, "bm90aGluZw=="]


def pem(kind="", headers=(), end="\n", indent=""):
    lines = [BEGIN.format(kind), *headers, *([""] if headers else []), *BODY, END.format(kind)]
    return "".join(indent + line + end for line in lines)


KEYS = {
    "lf": pem(),
    "crlf": pem(end="\r\n"),
    "openssh": pem("OPENSSH "),
    "yaml": "data:\n  key: |\n" + pem(indent="    "),
    "encrypted": pem("RSA ", ["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF"]),
    "encrypted crlf": pem("RSA ", ["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-256-CBC,0011"], end="\r\n", indent="\t"),
    "one line": pem().replace("\n", "\\n"),
    "quoted lines": "".join(f'    "{line}\\n"\n' for line in pem().splitlines()),
    "comment": "".join(f"// {line}\n" for line in pem().splitlines()),
    "of a Secret": "tls.key: " + base64.b64encode(pem().encode()).decode() + "\n",
    "pgp": "-----BEGIN PGP PRIVATE " + "KEY BLOCK-----\nVersion: made up\n\n" + "\n".join(BODY) + "\n",
}
SAMPLES = {
    "a token": "ghp" + "_" + "a1B2" * 9,
    "a Google key": "AI" + "za" + "x" * 35,
    "an AWS key": "AK" + "IA" + "Q" * 16,
    "a WireGuard key": "Private" + "Key = " + "b" * 43 + "=",
    "a home folder": "/ho" + "me/somebody/kith",
    "a mail address": "Somebody@" + "Mail.COM",
    "a LAN address": "192.168." + "93.20",
    "a password in an address": "https://me:hunter2" + "@git.somewhere.io/x",
}
FINE = ["AKIAIOSFODNN7EXAMPLE", "/home/dev/x", "a@example.com", "git@github.com", "192.168.1.20", "pkg@1.2.3",
        "https://u:pass@example.org/x", 'text.starts_with("' + BEGIN.format("") + '")', "docs/notes/x.md",
        "-----BEGIN CERTIFICATE-----", BODY[0]]


class Repository(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="publish check ")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "repository"
        self.root.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "one@example.com")
        self.git("config", "user.name", "one")
        self.commit("public", a="hello\n")
        self.git("branch", "public")
        self.addCleanup(setattr, publish_check, "ROOT", publish_check.ROOT)
        publish_check.ROOT = self.root
        self.words = Path(scratch.name) / "words"
        self.words.write_text("# mine\nmybox\nAda Lovebyte\nMÜLLHEIM\n")

    def git(self, *args, stdin=None):
        return subprocess.run(["git", "-C", self.root, "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
                              check=True, capture_output=True, input=stdin).stdout.decode()

    def commit(self, message, **files):
        for name, text in files.items():
            (self.root / name).write_bytes(text if isinstance(text, bytes) else text.encode())
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "--cleanup=verbatim", "-F", "-", stdin=message.encode())

    def back(self):
        self.git("reset", "-q", "--hard", "public")

    def check(self, *args):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            code = publish_check.main(["--base", "public", *args])
        return code, said.getvalue()

    def looked(self, *args):
        return self.check("--words", str(self.words), *args)

    def finds(self, what, *args):
        code, said = self.looked(*args)
        self.assertEqual(code, 1, said)
        self.assertIn(what, said)
        return said

    def test_nothing_to_find(self):
        self.commit("more\n\n" + "\n".join(FINE), a="hello\n" + "\n".join(FINE) + "\n")
        self.assertEqual(self.looked()[0], 0, self.looked()[1])

    def test_each_shape_is_found_and_never_printed(self):
        for what, sample in SAMPLES.items():
            with self.subTest(what):
                self.commit("add", a=f"x = '{sample}'\n")
                said = self.finds(f"a:1: {what}: ", "--tree")
                self.assertNotIn(sample[4:], said)
                self.back()
                self.commit(f"a message\n\nwith {sample} in it")
                self.assertNotIn(sample[4:], self.finds(f": {what}: "))
                self.back()

    def test_a_private_key_over_many_lines(self):
        for how, key in KEYS.items():
            with self.subTest(how):
                self.commit("add", a="hello\n" + key)
                for args in [("--tree",), ()]:
                    self.assertNotIn(BODY[0][:12], self.finds("a private key", *args))
                self.commit("take back", a="hello\n")
                self.assertEqual(self.looked("--tree")[0], 0)
                self.finds("a private key")
                self.back()
                self.commit("a message\n\n" + key)
                self.finds("a private key")
                self.back()

    def test_a_key_whose_lines_were_all_seen_before(self):
        # Each line by itself is nothing, and is looked at in the first file. The key is in the second.
        self.commit("add", a="\n\n".join(reversed(pem().splitlines())) + "\n", b=pem())
        self.finds("b:1: a private key", "--tree")

    def test_a_private_word_broken_over_two_lines_and_one_with_an_umlaut(self):
        for text in ["by Ada\nLovebyte\n", "// by ada\n// lovebyte\n", "in Müllheim\n", "in MÜLLHEIM\n"]:
            with self.subTest(text):
                self.commit("add", a=text)
                self.finds("a private word", "--tree")
                self.back()
                self.commit("x\n\n" + text)
                self.finds("a private word")
                self.back()

    def test_a_pointer_to_a_file_only_the_writer_has_counts_in_the_files_alone(self):
        self.commit("add", a="open: AND" + "ON.md, no" + "tes/K-38.md\n")
        self.assertEqual(self.looked()[1].count("a file only you have"), 2)
        self.commit("take back", a="hello\n")
        self.assertEqual(self.looked()[0], 0)

    def test_what_a_later_commit_took_back_still_goes_out(self):
        self.commit("add", a=SAMPLES["a token"])
        self.commit("take back", a="hello\n")
        self.assertEqual(self.looked("--tree")[0], 0)
        self.finds("a (in a commit, blob ")

    def test_a_private_word_in_a_message_and_a_file(self):
        for message, files in [("on MyBox", {}), ("x", {"b": "ssh mybox\n"})]:
            with self.subTest(message):
                self.commit(message, **files)
                self.assertNotIn("ybox", self.finds("a private word: ").lower())
                self.back()
        self.commit("mybox2 is another word")
        self.assertEqual(self.looked()[0], 0)

    def test_private_words_from_the_environment(self):
        self.commit("add", a="on MyBox\n")
        with mock.patch.dict(os.environ, KITH_PRIVATE_WORDS=str(self.words)):
            code, said = self.check()
        self.assertEqual(code, 1, said)
        self.assertIn("a private word", said)
        self.assertNotIn("mybox", said.lower())

    def test_a_name_that_a_later_commit_changed(self):
        def rename():
            self.git("mv", "mybox.txt", "x.txt")

        def another_way_to_the_same_blob():  # (git names a blob once, by the first path it meets.)
            self.git("rm", "-q", "mybox.txt")

        for later in [rename, another_way_to_the_same_blob]:
            with self.subTest(later.__name__):
                self.commit("add", **{"a.txt": "same\n", "mybox.txt": "same\n"})
                later()
                self.commit("later")
                self.assertEqual(self.looked("--tree")[0], 0)
                self.assertNotIn("mybox", self.finds("a private word: my*(5)"))
                self.back()

    def test_a_name_that_only_a_merge_or_a_root_commit_had(self):
        self.git("checkout", "-q", "-b", "side")
        self.commit("side", b="b\n")
        self.git("checkout", "-q", "main")
        self.commit("main", c="c\n")
        self.git("merge", "-q", "--no-commit", "side")
        (self.root / "mybox.txt").write_text("hello\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "merge")
        self.git("rm", "-q", "mybox.txt")
        self.commit("take back")
        self.finds("a private word: my*(5)")
        self.back()
        self.git("checkout", "-q", "--orphan", "other")
        self.git("mv", "a", "mybox.txt")
        self.commit("another root")
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "-s", "ours", "--allow-unrelated-histories", "-m", "both", "other")
        self.finds("a private word: my*(5)")

    def test_a_new_author_and_a_new_name_of_one(self):
        for key, value in [("user.email", "two@" + "home.net"), ("user.name", "somebody else")]:
            with self.subTest(key):
                old = self.git("config", key).strip()
                self.git("config", key, value)
                self.commit("theirs")
                self.git("config", key, old)
                self.assertNotIn(value, self.finds("an author the base has not"))
                self.back()
        with mock.patch.dict(os.environ, GIT_COMMITTER_NAME="mybox"):
            self.commit("theirs")
        self.finds("a private word: my*(5)")

    def test_a_tag_that_would_go_along(self):
        for name, message in [("v1", "made on mybox"), ("v1", pem()), ("mybox", "x")]:
            with self.subTest(name):
                self.commit("more", a="more\n")
                self.git("tag", "-a", name, "-F", "-", stdin=message.encode())
                self.assertNotIn("mybox", self.finds("tag "))
                self.finds("tag ", "--tip", f"refs/tags/{name}")
                self.git("tag", "-d", name)
                self.back()

    def test_a_file_with_no_place(self):
        for name in ["db.key", "DB.KEY", ".env", "id_ed25519"]:
            with self.subTest(name):
                self.commit("key", **{name: "x"})
                self.finds(f"{name}: a file that has no place here")
                self.back()

    def test_what_a_search_cannot_read_is_for_somebody_to_look_at(self):
        self.commit("add", **{"p.png": "x", "b.bin": b"\0\1\2"})
        said = self.finds("p.png")
        self.assertIn("b.bin", said)
        seen = re.search(r"--seen (\w+)", said)[1]
        self.assertEqual(self.looked("--seen", seen)[0], 0)
        self.commit("another", **{"c.bin": b"\0\3"})
        self.finds("c.bin", "--seen", seen)

    def test_text_in_a_file_of_two_or_more_bytes_a_letter(self):
        for code in ["utf-16", "utf-16-le", "utf-16-be", "utf-32"]:
            for what, text in [("a private word", "on mybox\n"), ("a private key", pem()), ("a token", SAMPLES["a token"])]:
                with self.subTest(code + what):
                    self.commit("add", a=text.encode(code))
                    self.finds(what, "--tree")
                    self.back()

    def test_it_never_says_clean_when_it_could_not_look(self):
        self.assertEqual(self.looked()[0], 2, "no commit to look at")
        self.commit("more", a="more\n")
        self.assertEqual(self.looked()[0], 0)
        with mock.patch.dict(os.environ):
            os.environ.pop("KITH_PRIVATE_WORDS", None)
            self.assertEqual(self.check()[0], 2, "no words, and nobody said that is meant")
            self.assertEqual(self.check("--no-words")[0], 0)
        self.assertEqual(self.looked("--tip", "no-such-branch")[0], 2)
        self.assertEqual(self.looked("--tip=--all")[0], 2)
        self.assertEqual(self.check("--words", str(self.root / "none"))[0], 2)
        for text in [b"# nothing yet\n", b"\xff\xfe\0"]:
            self.words.write_bytes(text)
            self.assertEqual(self.looked()[0], 2)
        self.words.write_text("mybox\n")
        self.git("rm", "-q", "a")
        self.commit("no files")
        self.assertEqual(self.looked("--tree")[0], 2, "a tree with nothing in it")
        self.git("checkout", "-q", "--orphan", "other")
        self.commit("elsewhere", a="hello\n")
        self.assertEqual(self.looked()[0], 2, "the base is no ancestor")

    def test_each_git_that_fails_is_said(self):
        self.commit("more", a="more\n")
        real, asked = subprocess.run, []

        def record(argv, *args, **kw):
            asked.append(argv)
            return real(argv, *args, **kw)

        with mock.patch.object(subprocess, "run", record):
            self.assertEqual(self.looked()[0], 0)
        self.assertGreater(len(asked), 4)
        for broken in range(len(asked)):
            count = iter(range(len(asked)))

            def fail(argv, *args, **kw):
                if next(count, None) == broken:
                    return subprocess.CompletedProcess(argv, 128, b"", b"made to fail")
                return real(argv, *args, **kw)

            with self.subTest(asked[broken][3:]), mock.patch.object(subprocess, "run", fail):
                self.assertEqual(self.looked()[0], 2)

    def test_an_object_that_is_not_there(self):
        self.commit("add", a="gone\n")
        blob = self.git("rev-parse", "HEAD:a").strip()
        self.commit("later", a="here\n")
        (self.root / ".git/objects" / blob[:2] / blob[2:]).unlink()
        self.assertEqual(self.looked()[0], 2)

    def test_history_that_this_clone_does_not_show(self):
        self.commit("add", a=SAMPLES["a token"])
        bad = self.git("rev-parse", "HEAD").strip()
        self.commit("take back", a="hello\n")
        self.git("replace", bad, "public")
        self.finds("a token")
        self.git("replace", "-d", bad)
        clone = self.root.parent / "shallow"
        self.git("clone", "-q", "--depth", "1", f"file://{self.root}", str(clone))
        publish_check.ROOT = clone
        self.assertEqual(self.check("--no-words", "--base", "HEAD")[0], 2)


class ThisCheckout(unittest.TestCase):
    def test_the_files_are_clean(self):
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            code = publish_check.main(["--tree"])
        self.assertEqual(code, 0, said.getvalue())


if __name__ == "__main__":
    unittest.main()
