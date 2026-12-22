#!/bin/sh
# Prunes the OS build cache's kernels: `sh os/prune.sh CACHE KEY`, run by build.sh once the
# kernel for KEY is ready (the cache is locked by then). KEY's kernel folder is touched, which
# is how a use is recorded; a kernel folder (kernel-*) that no build has used for
# KITH_OS_KERNEL_DAYS days (30 by default) is removed, KEY's never. Everything else in the cache
# is left alone. A day count is 1 or more with no leading zero: 0 would remove every kernel but
# this build's while another build may be using one (build.sh has let go of the lock by then),
# and a leading zero is read as octal.
# Transitional: the folder's mtime is the only record of a use, so a build from an older checkout
# that shares this cache records none.
set -eu
cache=$1
key=$2
days=${KITH_OS_KERNEL_DAYS:-30}
case $days in
'' | 0* | *[!0-9]*) echo "prune.sh: KITH_OS_KERNEL_DAYS must be 1 or more, with no leading zero: $days" >&2; exit 1 ;;
esac
[ -n "$cache" ] && [ -n "$key" ] || { echo "prune.sh: needs CACHE and KEY" >&2; exit 1; }
[ ! -d "$cache/kernel-$key" ] || touch "$cache/kernel-$key"
find "$cache" -mindepth 1 -maxdepth 1 -type d -name 'kernel-*' ! -name "kernel-$key" \
    -mmin +$((days * 1440)) -exec rm -rf {} +
