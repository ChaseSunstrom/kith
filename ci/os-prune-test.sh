#!/bin/sh
# Checks os/prune.sh on a fake OS build cache: a kernel folder that no build has used for
# 30 days goes; one used lately stays; the current key's stays however old it is (and is
# touched by the use); a folder that is not a kernel's stays; KITH_OS_KERNEL_DAYS sets the
# days. Exit 0 when all of that holds, 1 otherwise. Needs nothing but sh, find and touch.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "$HOME/.cache/kith-os-prune.XXXXXX")
trap 'rm -rf "$work"' EXIT
cache=$work/cache
failed=0
gone() { [ ! -e "$cache/$1" ] || { echo "os-prune-test: $1 was kept" >&2; failed=1; }; }
kept() { [ -d "$cache/$1" ] || { echo "os-prune-test: $1 was removed" >&2; failed=1; }; }

mkdir -p "$cache/kernel-old" "$cache/kernel-recent" "$cache/kernel-current" "$cache/firmware-x"
touch -d '40 days ago' "$cache/kernel-old" "$cache/kernel-current" "$cache/firmware-x"
touch -d '2 days ago' "$cache/kernel-recent"
sh "$root/os/prune.sh" "$cache" current
gone kernel-old
kept kernel-recent
kept kernel-current
kept firmware-x
if [ -z "$(find "$cache/kernel-current" -maxdepth 0 -mmin -5)" ]; then
    echo "os-prune-test: the current key's folder was not touched by its use" >&2
    failed=1
fi

# The days are KITH_OS_KERNEL_DAYS: a folder 40 days old stays when they are 60.
mkdir -p "$cache/kernel-old"
touch -d '40 days ago' "$cache/kernel-old"
KITH_OS_KERNEL_DAYS=60 sh "$root/os/prune.sh" "$cache" current
kept kernel-old

# 0 would remove every kernel but the current one at once, and a leading zero is read as octal
# (010 is 8 days): both are refused, and refusing removes nothing.
for days in 0 00 010 abc -1; do
    if KITH_OS_KERNEL_DAYS=$days sh "$root/os/prune.sh" "$cache" current 2>/dev/null; then
        echo "os-prune-test: KITH_OS_KERNEL_DAYS=$days was accepted" >&2
        failed=1
    fi
    kept kernel-old
done

[ "$failed" = 0 ] && echo "os-prune-test: ok"
exit "$failed"
