"""What a push would make public, looked through before it goes out: this repository is public,
and what was pushed once cannot be taken back.

    python3 ci/publish_check.py                  # the files at HEAD, and every commit since origin/main
    python3 ci/publish_check.py --base A --tip B
    python3 ci/publish_check.py --tree           # the files at HEAD alone (what CI has: no history)

It reads git's objects, not the working files, so what is not committed is not looked at. Of the
commits it reads every version of every file, every name a file had, the messages, the authors and
the tags on them: a secret added in one commit and taken out in the next goes out too. It looks for
private keys and tokens by their shape, home folders, mail addresses, 192.168 addresses, passwords
in web addresses, files that have no place here (a session's notes, a key) and authors the base
has not. Pictures and files that are not text, where the base has not the same, are for somebody to
open: it lists them with a word that says "these and no others were looked at" (--seen WORD).

What only you can know (your machines' names and addresses, your domain, your other projects) it
reads from a file of your own, one a line, `#` for a comment: --words FILE, or
$KITH_PRIVATE_WORDS. That file never belongs in here. Without it a look at commits is refused,
unless --no-words says that you mean it.

A value found is printed as its first two letters and its length. The exit is 0 when nothing was
found, 1 when something was, 2 when it could not look (no commits, a git that failed, a clone
without its whole history): that is never the same as nothing found.
"""
import argparse
import base64
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# What one line can hold: (what it is, its shape, the values that are made up and may stay).
SHAPES = [
    ("a token", r"(?<!\w)(?:(?:gh[pousr]|npm|hf)_[A-Za-z0-9]{20,}|(?:github_pat_|dop_v1_)\w{20,}"
     r"|(?:glpat-|sk-ant-|sk-proj-|tskey-|xox[abprs]-)[\w-]{16,})", r"$^"),
    ("a Google key", r"AIza[\w-]{35}|GOCSPX-[\w-]{20,}", r"$^"),
    ("an AWS key", r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])", r"AKIA\w+EXAMPLE"),  # (Amazon's own example.)
    ("a WireGuard key", r"[Pp]rivate_?[Kk]ey[\"']?\s*[=:]\s*[\"']?[A-Za-z0-9+/]{43}=(?![\w=])",
     r".*yAnz5TF\+lXXJte14tji3zlMNq\+hd2rYUIgJBgB3fBmk="),  # (The one in WireGuard's own manual, wg(8).)
    ("a home folder", r"(?<![\w.~-])/(?:home|Users)/[A-Za-z][\w-]*",
     r"/(?:home|Users)/(?:USER|user|you|dev|app|web|w|worker|ada|runner)"),
    ("a mail address", r"(?<![\w.+/:-])[\w.+-]{2,64}@(?:[\w-]+\.)+[A-Za-z]{2,}(?!\w)",
     r".*@(?:[\w-]+\.)*(?:example(?:\.(?:com|org|net))?|test|invalid|localhost)|noreply@.*|.*@users\.noreply\.github\.com|git@.*"),
    # The networks the tests and the guide are written with. A new one is as likely somebody's own.
    ("a LAN address", r"(?<![\w.])192\.168\.\d{1,3}\.\d{1,3}(?![\w.]*\d)", r"192\.168\.(?:(?:0|1|2|4|7|77)\.\d+|3\.2)"),
    ("a password in an address", r"\b[a-z][a-z0-9+.-]{1,15}://[^\s:/@'\"{}$<>]{1,60}:[^\s/@'\"{}$<>]{3,}@[\w.-]+",
     r".*@(?:[\w-]+\.)*example(?:\.(?:com|org|net))?|.*@(?:10\.0\.0\.\d+|8\.8\.8\.8)"),
]
SHAPES = [(what, re.compile(shape), re.compile(fine)) for what, shape, fine in SHAPES]
# What each of those must hold as plain bytes: most lines are passed over without a regular expression.
HINT = re.compile(rb"gh[pousr]_|github_pat_|glpat-|npm_|dop_v1_|hf_|sk-|tskey-|xox|AIza|GOCSPX|AKIA|ASIA"
                  rb"|rivate_?[Kk]ey|/home/|/Users/|@|192\.168\.")
# A private key has its header on one line and what it is on the next ones, so it is looked for in the whole
# text: the header, then what may stand between (line ends, also written out as \n; an indent, quotes, a
# comment's marks; an encrypted key's own headers), then a run of base64. The header alone is only code.
KEY = re.compile(rb"-{4,5} ?BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)? ?-{4,5}")
KEY_BODY = re.compile(rb"(?:\\[nr]|[A-Za-z][A-Za-z0-9-]*: [^\r\n\\\"]*|[\s\"'`,;|>*#/+\\-])*+[A-Za-z0-9+/]{16}")
KEY_IN_BASE64 = re.compile(rb"LS0tLS1CRUdJTi[A-Za-z0-9+/]{40,}")  # (`-----BEGIN `, as a Secret or a kubeconfig has it.)
# A pointer to a file nobody else has. It tells nothing, so only the files at the tip are held to it.
POINTER = re.compile(rb"\bANDON\.md\b|(?<![\w/])notes/[A-Z]+-\d+\.md\b")
NO_PLACE = re.compile(r"(?:^|/)(?:\.env(?:\.\w+)?|\.foreman|\.sampo|\.fm-[\w.-]+|\.claude|ANDON\.md|\.netrc|\.pgpass"
                      r"|id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:key|pem|p12|pfx|jks|kdbx))(?:/|$)", re.I)
PICTURE = re.compile(r"\.(?:png|jpe?g|gif|webp|avif|mp4|webm|mov|wav|mp3|ogg|pdf)$", re.I)
IDENTITY = re.compile(rb"(?:author|committer|tagger) (.*<(.*)>) \d+ [+-]\d+")
NOBODY = {"noreply@anthropic.com", "noreply@github.com"}


class CouldNotLook(Exception):
    """Never to be read as nothing found."""


def environment():
    # Of this repository and no other (a hook's git says which one it runs in), and as a push sends it: not
    # what `git replace` puts in an object's place, and nothing fetched on the way.
    env = {k: v for k, v in os.environ.items() if k not in {
        "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_NAMESPACE", "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_SHALLOW_FILE", "GIT_GRAFT_FILE"}}
    return env | {"GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1", "LC_ALL": "C"}


def git(*args, stdin=b""):
    done = subprocess.run(["git", "-C", str(ROOT), *args], input=stdin, capture_output=True, env=environment())
    if done.returncode:
        raise CouldNotLook(f"git {args[0]} failed ({done.returncode}): {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def lines_of(out):
    """(Not `splitlines`: a file's name may hold what that takes for the end of a line.)"""
    return [line for line in out.decode(errors="replace").split("\n") if line]


def objects(ids):
    """(id, its kind, its bytes) of each of `ids`, by one `git cat-file`."""
    with subprocess.Popen(["git", "-C", str(ROOT), "cat-file", "--batch"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, env=environment()) as p:
        for oid in ids:
            p.stdin.write(oid.encode() + b"\n")
            p.stdin.flush()
            head = p.stdout.readline().split()
            if len(head) != 3:
                raise CouldNotLook(f"git has no object {oid}")
            body = p.stdout.read(int(head[2]))
            if len(body) != int(head[2]) or p.stdout.read(1) != b"\n":
                raise CouldNotLook(f"git gave a part of {oid}")
            yield oid, head[1].decode(), body
        p.stdin.close()
        if p.wait():
            raise CouldNotLook(f"git cat-file failed ({p.returncode})")


def mask(value):
    return f"{value[:2]}*({len(value)})"


class Words:
    """The private words: those of one piece are looked for line by line, those with a space over line ends too."""

    def __init__(self, path):
        lines = (" ".join(line.split("#")[0].split()) for line in Path(path).read_text(encoding="utf-8").split("\n"))
        words = sorted({line for line in lines if line}, key=len, reverse=True)
        if not words:
            raise CouldNotLook(f"{path} has no words in it")
        self.line = self.pattern([w for w in words if " " not in w])
        self.text = self.pattern([w for w in words if " " in w])

    @staticmethod
    def pattern(words):
        def letter(c):  # (`re.I` over bytes knows ASCII alone.)
            both = sorted({c.lower().encode(), c.upper().encode(), c.encode()})
            return rb"[\s/*#>]+" if c == " " else b"(?:" + b"|".join(map(re.escape, both)) + b")"

        # (A word of its own: `ana` is not found in `banana`, and an address not in a longer one.)
        return words and re.compile(rb"(?<![A-Za-z0-9])(?:" + b"|".join(b"".join(map(letter, w)) for w in words)
                                    + rb")(?![A-Za-z0-9])")


def readings(body):
    """The text of a file as a search can read it. UTF-16 and UTF-32 have a zero beside each plain letter."""
    if b"\0" not in body:
        return [body]
    out = [body, body.replace(b"\0", b"")]
    if body[:2] in (b"\xff\xfe", b"\xfe\xff"):
        out.append(body.decode("utf-16", errors="replace").encode(errors="replace"))
    return out


def found_in(body, words, seen):
    """What a text (bytes) holds that must not go out: (what it is, the value, its line). What is in `seen` was
    looked at before and is passed over: a line for what fits on one, never for what goes over several."""
    out = []

    def once(what, value, start):
        if (what, value) not in seen:
            seen.add((what, value))
            out.append((what, value.decode(errors="replace"), text.count(b"\n", 0, start) + 1))

    for text in readings(body):
        for m in KEY.finditer(text):
            if KEY_BODY.match(text, m.end()):
                once("a private key", text[m.start():m.end() + 200], m.start())
        for m in KEY_IN_BASE64.finditer(text):
            if KEY.search(base64.b64decode(m[0][:len(m[0][:80]) // 4 * 4])):
                once("a private key", m[0], m.start())
        if words and words.text:
            for m in words.text.finditer(text):
                once("a private word", m[0], m.start())
        for number, line in enumerate(text.split(b"\n"), 1):
            if line in seen:
                continue
            seen.add(line)
            if HINT.search(line):
                said = line.decode(errors="replace")
                for what, shape, fine in SHAPES:
                    out += [(what, m[0], number) for m in shape.finditer(said) if not fine.fullmatch(m[0])]
            if words and words.line:
                out += [("a private word", m[0].decode(errors="replace"), number) for m in words.line.finditer(line)]
    return out


def commit_of(name):
    return git("rev-parse", "--verify", "--end-of-options", name + "^{commit}").decode().strip()


def paths_out_of_place(paths, words):
    out = [("a file that has no place here", None, p) for p in paths if NO_PLACE.search(p)]
    return out + [(what, value, f"the name of {p}") for p in paths for what, value, _ in found_in(p.encode(), words, set())]


def look_at_tree(tip, words, seen):
    files = {}
    for entry in git("ls-tree", "-r", "-z", tip).split(b"\0"):
        if entry:
            meta, path = entry.split(b"\t", 1)
            files[path.decode(errors="replace")] = meta.split()[1:]
    if not files:
        raise CouldNotLook(f"there are no files at {tip[:10]}")
    where = {}
    for path, (kind, oid) in files.items():
        if kind == b"blob":
            where.setdefault(oid.decode(), path)
    out = paths_out_of_place(files, words)
    for oid, _, body in objects(where):
        out += [(what, value, f"{where[oid]}:{n}") for what, value, n in found_in(body, words, seen)]
        for m in POINTER.finditer(body):
            out.append(("a file only you have", m[0].decode(), "%s:%d" % (where[oid], body.count(b"\n", 0, m.start()) + 1)))
    return out, len(files)


def look_at_record(at, body, known, words, seen):
    """A commit or a tag as git keeps it: all of its headers (a merge holds the tag it merged) and its message."""
    out, rest = [], []
    head, gap, message = body.partition(b"\n\n")
    for line in head.split(b"\n"):
        who = IDENTITY.fullmatch(line)
        name = who and who[1].decode(errors="replace")
        if name in known:
            continue  # (Public already, as it stands.)
        if who and who[2].decode(errors="replace") not in NOBODY:
            out.append(("an author the base has not", name, at))
        rest.append(line)
    return out + [(what, value, at) for what, value, _ in found_in(b"\n".join(rest) + gap + message, words, seen)]


def tags(tip, commit):
    """(name, object) of each tag on what would be pushed: `git push --follow-tags` sends them along."""
    out = []
    for line in lines_of(git("for-each-ref", f"--merged={commit}", "--format=%(objectname) %(refname)", "refs/tags")):
        oid, _, name = line.partition(" ")
        out.append((name.removeprefix("refs/tags/"), oid))
    return [*out, (tip, git("rev-parse", "--verify", "--end-of-options", tip).decode().strip())]


def look_at_commits(base, tip, tip_name, words, seen):
    span = f"{base}..{tip}"
    commits = lines_of(git("rev-list", span))
    if not commits:
        raise CouldNotLook("there is no commit that the base has not: nothing would be pushed")
    listed = [line.partition(" ")[::2] for line in lines_of(git("rev-list", "--objects", span))]
    if not set(commits) <= {oid for oid, _ in listed}:
        raise CouldNotLook("git listed the commits twice and not the same")
    had = {line.partition(" ")[0] for line in lines_of(git("rev-list", "--objects", base))}
    # `rev-list` names a blob once, by one path. Each name that any commit had goes out, so those are asked for apart
    # (by the plumbing command: no setting of the user's changes what it lists).
    names = git("diff-tree", "--stdin", "-r", "-m", "--root", "-z", "--name-only", "--no-renames", "--no-commit-id",
                "--ignore-submodules=none", stdin="".join(c + "\n" for c in commits).encode())
    names = {name.decode(errors="replace") for name in names.split(b"\0") if name}
    out = paths_out_of_place(sorted(names | {path for _, path in listed if path}), words)
    path_of = {oid: path for oid, path in listed if path}
    to_open = {}
    for oid, kind, body in objects(path_of):
        if kind != "blob":
            continue
        at = f"{path_of[oid]} (in a commit, blob {oid[:10]})"
        out += [(what, value, f"{at}:{n}") for what, value, n in found_in(body, words, seen)]
        if oid not in had and (PICTURE.search(path_of[oid]) or not is_text(body)):
            to_open[oid] = at
    known = set(lines_of(git("log", "--format=%an <%ae>%n%cn <%ce>", base)))
    for oid, _, body in objects(commits):
        out += look_at_record(f"commit {oid[:10]}", body, known, words, seen)
    for name, oid in tags(tip_name, tip):
        out += [(what, value, f"the name of tag {name}") for what, value, _ in found_in(name.encode(), words, set())]
        while True:  # (A tag may be of a tag.)
            (_, kind, body), = objects([oid])
            if kind != "tag":
                break
            out += look_at_record(f"tag {name}", body, known, words, seen)
            oid = body.split(b"\n", 1)[0].split(b" ")[1].decode()
    return out, len(commits), to_open


def is_text(body):
    try:
        return b"\0" not in body and body.decode() is not None
    except UnicodeDecodeError:
        return False


def whole_history(base, tip):
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise CouldNotLook("this clone does not have the whole history")
    grafts = ROOT / git("rev-parse", "--git-path", "info/grafts").decode().rstrip("\n")
    if grafts.exists():
        raise CouldNotLook(f"{grafts} changes what the history looks like")
    try:
        git("merge-base", "--is-ancestor", base, tip)
    except CouldNotLook:
        raise CouldNotLook("the base is not an ancestor of the tip: a push would be refused, or would rewrite") from None


def main(argv):
    ask = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    ask.add_argument("--base", default="origin/main", help="what is public already")
    ask.add_argument("--tip", default="HEAD", help="what would be pushed")
    ask.add_argument("--tree", action="store_true", help="the files at the tip alone")
    ask.add_argument("--words", default=os.environ.get("KITH_PRIVATE_WORDS"), help="a file of private words, one a line")
    ask.add_argument("--no-words", action="store_true", help="look at the commits without such a file")
    ask.add_argument("--seen", metavar="WORD", help="somebody opened the pictures and files listed with this word")
    args = ask.parse_args(argv)
    try:
        if not args.tree and not args.words and not args.no_words:
            raise CouldNotLook("no private words were given (--words FILE, or --no-words)")
        words = Words(args.words) if args.words else None
        seen, to_open = set(), {}
        tip = commit_of(args.tip)
        out, files = look_at_tree(tip, words, seen)
        said = f"{files} files at {tip[:10]}"
        if not args.tree:
            base = commit_of(args.base)
            whole_history(base, tip)
            more, commits, to_open = look_at_commits(base, tip, args.tip, words, seen)
            out += more
            said += f", {commits} commits since {base[:10]}"
    except (CouldNotLook, OSError, ValueError) as why:
        print(f"publish_check: could not look: {why}")
        return 2

    def shown(at):  # (Where it was found may hold a private word itself.)
        for _, value, _ in found_in(at.encode(), words, set()):
            at = at.replace(value, mask(value))
        return at

    for what, value, at in out:
        print(f"{shown(at)}: {what}" + (f": {value if what == 'a file only you have' else mask(value)}" if value else ""))
    word = hashlib.sha256("\n".join(sorted(to_open)).encode()).hexdigest()[:12]
    opened = args.seen == word
    for at in sorted(to_open.values()):
        print(f"{shown(at)}: new, and not for a search to read" + (" (looked at)" if opened else ": open it"))
    if to_open and not opened:
        print(f"publish_check: when somebody looked at these {len(to_open)}: --seen {word}")
    bad = len(out) + (0 if opened else len(to_open))
    print(f"publish_check: {said}, {'with' if words else 'WITHOUT'} private words: {bad} things that must not go out")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
