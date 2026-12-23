"""What a push would make public, looked through before it goes out: this repository is public,
and what was pushed once cannot be taken back.

    python3 ci/publish_check.py                  # the files at HEAD, and every commit since origin/main
    python3 ci/publish_check.py --base A --tip B
    python3 ci/publish_check.py --tree           # the files at HEAD alone (what CI has: no history)

It reads git's objects, not the working files, so what is not committed is not looked at. Of the
commits it reads every version of every file, the messages and the authors: a secret added in one
commit and taken out in the next goes out too. It looks for private keys and tokens by their shape,
home folders, mail addresses, LAN addresses, passwords in web addresses, files that have no place
here (a session's notes, a key), authors the base has not, and pictures the base has not.

What only you can know (your machines' names and addresses, your domain, your other projects) it
reads from a file of your own, one word a line, `#` for a comment: --words FILE, or
$KITH_PRIVATE_WORDS. That file never belongs in here. Without it a look at commits is refused,
unless --no-words says that you mean it.

A value found is printed as its first two letters and its length. The exit is 0 when nothing was
found, 1 when something was, 2 when it could not look.
"""
import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (what it is, its shape, the values that are made up and may stay)
SHAPES = [
    ("a private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*(?:\\n)?[A-Za-z0-9+/=]{16,}", r"$^"),
    ("a token", r"(?<!\w)(?:(?:gh[pousr]|npm|hf)_[A-Za-z0-9]{20,}|(?:github_pat_|dop_v1_)\w{20,}"
     r"|(?:glpat-|sk-ant-|sk-proj-|tskey-|xox[abprs]-)[\w-]{16,})", r"$^"),
    ("a Google key", r"AIza[\w-]{35}|GOCSPX-[\w-]{20,}", r"$^"),
    ("an AWS key", r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])", r"AKIA\w+EXAMPLE"),  # (Amazon's own example.)
    ("a home folder", r"(?<![\w.~-])/(?:home|Users)/[A-Za-z][\w-]*",
     r"/(?:home|Users)/(?:USER|user|you|dev|app|web|w|worker|ada|runner)"),
    ("a mail address", r"(?<![\w.+/:-])[\w.+-]{2,64}@(?:[\w-]+\.)+[a-z]{2,}(?!\w)",
     r".*@(?:[\w-]+\.)*(?:example(?:\.(?:com|org|net))?|test|invalid|localhost)|noreply@.*|.*@users\.noreply\.github\.com|git@.*"),
    # The networks the tests and the guide are written with. A new one is as likely somebody's own.
    ("a LAN address", r"(?<![\w.])192\.168\.\d{1,3}\.\d{1,3}(?![\w.]*\d)", r"192\.168\.(?:(?:0|1|2|4|7|77)\.\d+|3\.2)"),
    ("a password in an address", r"\b[a-z][a-z0-9+.-]{1,15}://[^\s:/@'\"{}$<>]{1,60}:[^\s/@'\"{}$<>]{3,}@[\w.-]+",
     r".*@(?:[\w-]+\.)*example(?:\.(?:com|org|net))?|.*@(?:10\.0\.0\.\d+|8\.8\.8\.8)"),
]
# A pointer to a file nobody else has. It tells nothing, so only the files at the tip are held to it.
POINTER = re.compile(rb"\bANDON\.md\b|(?<![\w/])notes/[A-Z]+-\d+\.md\b")
# What a shape must hold as plain bytes: most lines are passed over without a regular expression.
HINT = re.compile(rb"PRIVATE KEY|gh[pousr]_|github_pat_|glpat-|npm_|dop_v1_|hf_|sk-|tskey-|xox|AIza|GOCSPX|AKIA|ASIA"
                  rb"|/home/|/Users/|@|192\.168\.")
SHAPES = [(what, re.compile(shape), re.compile(fine)) for what, shape, fine in SHAPES]
NO_PLACE = re.compile(r"(?:^|/)(?:\.env(?:\.\w+)?|\.foreman|\.sampo|\.fm-[\w.-]+|\.claude|ANDON\.md|id_(?:rsa|ed25519)|[^/]+\.(?:key|pem|p12|kdbx))(?:/|$)")
PICTURE = re.compile(r"\.(?:png|jpe?g|gif|webp|avif|mp4|webm|mov|wav|mp3|ogg|pdf)$", re.I)
NOBODY = re.compile(r"noreply@anthropic\.com|.*@users\.noreply\.github\.com|.*@localhost")


def git(*args, stdin=None):
    done = subprocess.run(["git", "-C", str(ROOT), *args], input=stdin, capture_output=True)
    if done.returncode:
        raise SystemExit2(f"git {args[0]} failed: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


class SystemExit2(Exception):
    """It could not look: never to be read as nothing found."""


def mask(value):
    return f"{value[:2]}*({len(value)})"


def private_words(path):
    lines = (line.split("#")[0].strip().lower() for line in Path(path).read_text().splitlines())
    words = sorted({line for line in lines if line}, key=len, reverse=True)
    if not words:
        raise SystemExit2(f"{path} has no words in it")
    # (A word of its own: `ana` is not found in `banana`, and an address not in a longer one.)
    return re.compile(rb"(?<![a-z0-9])(?:" + b"|".join(re.escape(w.encode()) for w in words) + rb")(?![a-z0-9])")


def found_in(line, words):
    """What one line (bytes) holds that must not go out: (what it is, the value)."""
    out = []
    if HINT.search(line):
        text = line.decode(errors="replace")
        for what, shape, fine in SHAPES:
            out += [(what, m[0]) for m in shape.finditer(text) if not fine.fullmatch(m[0])]
    if words:
        out += [("a private word", m[0].decode(errors="replace")) for m in words.finditer(line.lower())]
    return out


def blobs(ids):
    """(id, its bytes) of each blob of `ids`, by one `git cat-file`."""
    with subprocess.Popen(["git", "-C", str(ROOT), "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        for oid in ids:
            p.stdin.write(oid.encode() + b"\n")
            p.stdin.flush()
            head = p.stdout.readline().split()
            if len(head) != 3:
                raise SystemExit2(f"git has no object {oid}")
            body = p.stdout.read(int(head[2]))
            p.stdout.read(1)
            if head[1] == b"blob":
                yield oid, body
        p.stdin.close()


def tree(rev):
    """path -> blob of the files at `rev`."""
    out = {}
    for entry in git("ls-tree", "-r", "-z", rev).split(b"\0"):
        if entry:
            meta, path = entry.split(b"\t", 1)
            if meta.split()[1] == b"blob":
                out[path.decode(errors="replace")] = meta.split()[2].decode()
    return out


def look(files, words, seen, pointers=False):
    """What the files hold: `files` is (where, blob id). A line looked at once is not looked at again."""
    where = {}
    for at, oid in files:
        where.setdefault(oid, at)
    out = []
    for oid, body in blobs(where):
        for number, line in enumerate(body.split(b"\n"), 1):
            if line in seen:
                continue
            seen.add(line)
            out += [(what, value, f"{where[oid]}:{number}") for what, value in found_in(line, words)]
            if pointers:
                out += [("a file only you have", m[0].decode(), f"{where[oid]}:{number}") for m in POINTER.finditer(line)]
    return out


def paths_out_of_place(paths, words):
    out = [("a file that has no place here", p, p) for p in paths if NO_PLACE.search(p)]
    return out + [(what, value, f"the name of {p}") for p in paths for what, value in found_in(p.encode(), words)]


def look_at_tree(rev, words, seen):
    files = tree(rev)
    return paths_out_of_place(files, words) + look(files.items(), words, seen, pointers=True), len(files)


def look_at_commits(base, tip, words, seen):
    span = f"{base}..{tip}"
    out, files, count = [], [], 0
    for line in git("rev-list", "--objects", span).decode(errors="replace").splitlines():
        oid, _, path = line.partition(" ")
        if path:
            files.append((f"{path} (in a commit, blob {oid[:10]})", oid))
    out += paths_out_of_place({at.split(" (in a commit")[0] for at, _ in files}, words)
    out += look(files, words, seen)
    known = set(git("log", "--format=%ae%n%ce", base).decode(errors="replace").split("\n"))
    for commit in git("log", "-z", "--format=%H%n%ae%n%ce%n%an%n%cn%n%B", span).split(b"\0"):
        if not commit.strip():
            continue
        count += 1
        oid, author, committer, *message = commit.lstrip(b"\n").split(b"\n")
        at = f"commit {oid.decode()[:10]}"
        for mail in {author.decode(errors="replace"), committer.decode(errors="replace")} - known:
            if not NOBODY.fullmatch(mail):
                out.append(("an author the base has not", mail, at))
        for line in message:
            if line not in seen:
                seen.add(line)
                out += [(what, value, at) for what, value in found_in(line, words)]
    # A picture is one the base never had, by its bytes: a picture says nothing to a search.
    had = {line.split(" ")[0] for line in git("rev-list", "--objects", base).decode(errors="replace").splitlines()}
    pictures = sorted({at for at, oid in files if PICTURE.search(at.split(" (in a commit")[0]) and oid not in had})
    return out, count, pictures


def main(argv):
    ask = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ask.add_argument("--base", default="origin/main", help="what is public already")
    ask.add_argument("--tip", default="HEAD", help="what would be pushed")
    ask.add_argument("--tree", action="store_true", help="the files at the tip alone")
    ask.add_argument("--words", default=os.environ.get("KITH_PRIVATE_WORDS"), help="a file of private words, one a line")
    ask.add_argument("--no-words", action="store_true", help="look at the commits without such a file")
    ask.add_argument("--pictures-seen", action="store_true", help="somebody looked at the new pictures")
    args = ask.parse_args(argv)
    try:
        if not args.tree and not args.words and not args.no_words:
            raise SystemExit2("no private words were given (--words FILE, or --no-words)")
        words = private_words(args.words) if args.words else None
        seen = set()
        out, files = look_at_tree(args.tip, words, seen)
        said, pictures = f"{files} files", []
        if not args.tree:
            if subprocess.run(["git", "-C", str(ROOT), "merge-base", "--is-ancestor", args.base, args.tip],
                              capture_output=True).returncode:
                raise SystemExit2(f"{args.base} is not an ancestor of {args.tip}: a push would be refused, or would rewrite")
            more, commits, pictures = look_at_commits(args.base, args.tip, words, seen)
            out += more
            said += f", {commits} commits since {args.base}"
    except (SystemExit2, OSError) as why:
        print(f"publish_check: could not look: {why}")
        return 2
    for what, value, at in out:
        print(f"{at}: {what}: {value if what.startswith('a file') else mask(value)}")
    for picture in pictures:
        print(f"{picture}: a new picture: look at it" + (" (seen)" if args.pictures_seen else ", then --pictures-seen"))
    bad = len(out) + (0 if args.pictures_seen else len(pictures))
    print(f"publish_check: {said}, {'with' if words else 'WITHOUT'} private words: {bad} things that must not go out")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
