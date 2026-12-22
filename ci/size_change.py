#!/usr/bin/env python3
"""Record two builds in one size measurement for sampo task evidence --run.

    python3 ci/size_change.py kithd 'sh ../before/ci/musl.sh' 'sh ci/musl.sh'

Each command prints one output directory, as ci/musl.sh does. For an already
built release use 'realpath path/to/release'. Commands use shell quoting for
arguments but run directly. Both may write the same binary.
"""

import argparse
from pathlib import Path
import shlex
import subprocess


def size(command, binary):
    args = shlex.split(command)
    if not args:
        raise ValueError("expected a build command")
    lines = subprocess.check_output(args, text=True).splitlines()
    if len(lines) != 1 or not lines[0].strip():
        raise ValueError("expected one output directory")
    path = Path(lines[0]) / binary
    if not path.is_file():
        raise ValueError(f"no {binary} file in the output directory")
    return path.stat().st_size


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", choices=("kith", "kith-remote", "kithd"))
    parser.add_argument("before")
    parser.add_argument("after")
    args = parser.parse_args()

    def measure(label, command):
        try:
            return size(command, args.binary)
        except subprocess.CalledProcessError as error:
            parser.exit(1, f"{label} build failed with exit {error.returncode}\n")
        except (OSError, ValueError) as error:
            parser.exit(1, f"{label} build failed: {error}\n")

    before = measure("before", args.before)
    after = measure("after", args.after)
    print(f"{args.binary} bytes before {before} after {after} change {after - before:+d}")


if __name__ == "__main__":
    main()
