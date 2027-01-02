"""Check changed boot paths before closing work. Run from the repository root.

With no argument use the branch changes, including work in progress. On main
check the working tree, or the last commit when clean. A named scenario always
runs. Unlike ad hoc ci/vm.sh runs, these checks require a completed guest.
"""

import argparse
import os
import subprocess
import sys


COMMON = {
    "ci/boot_check.py", "ci/vm.sh", "crates/kithd/src/init.rs",
    "os/build.sh", "os/fetch.sh", "os/kernel.sh", "os/kernel.config", "os/media.sh",
}
INPUTS = {
    "image": COMMON | {"ci/vm/tests.sh"},
    "tpm": COMMON | {"ci/vm/netboot.sh", "ci/vm/machines.sh"} | {
        f"crates/kithd/src/{name}.rs" for name in ("update", "crypt", "tpm", "predict", "os")
    },
}
FINISHED = {
    "image": {"blank state initialized once and kept, damaged state refused", "UEFI boot from the image"},
    "tpm": {"an update from a stick sealed nothing ahead"},
}


def changes():
    def git(*args):
        return os.fsdecode(subprocess.check_output(["git", *args]))

    def diff(base):
        return set(git("diff", "--no-renames", "--name-only", "-z", base, "--").split("\0")) - {""}

    head = git("rev-parse", "HEAD").strip()
    base = head
    if git("branch", "--list", "main").strip():
        base = git("merge-base", head, "refs/heads/main").strip()
    paths = diff(base)
    untracked = set(git("ls-files", "--others", "--exclude-standard", "-z").split("\0"))
    paths.update(untracked.intersection(set.union(*INPUTS.values())))
    if base == head and not paths:
        parents = git("rev-list", "--parents", "-1", head).split()[1:]
        paths = diff(parents[0]) if parents else set(git("ls-files", "-z").split("\0"))
    return paths


def run(test):
    command = ["sh", "ci/vm.sh", "--test", test]
    env = os.environ.copy()
    # Use the checkout's binaries, the normal image, real guests and isolated networking.
    for key in ("KITH_OS_BIN", "KITH_OS_SPEC", "KITH_VM_STUB", "KITH_VM_NO_TPM_LOG", "KITH_E2E"):
        env.pop(key, None)
    print("Checking", *command, flush=True)
    remaining = FINISHED[test].copy()
    # The console can hold private guest data. Only publish the outcome.
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="replace") as guest:
        for line in guest.stdout:
            if line.startswith("vm.sh: ok: "):
                remaining = {part for part in remaining if part not in line}
    if guest.returncode or remaining:
        print(f"{test} did not complete (exit {guest.returncode}). Run {' '.join(command)} locally for details.",
              file=sys.stderr)
        return False
    print(f"{test} passed")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("test", nargs="?", choices=INPUTS)
    test = parser.parse_args().test
    if test:
        return not run(test)
    paths = changes()
    return not all(run(name) for name, inputs in INPUTS.items() if paths & inputs)


if __name__ == "__main__":
    raise SystemExit(main())
