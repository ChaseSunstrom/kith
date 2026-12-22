#!/bin/sh
# Checks os/conflicts.sh, which os/build.sh runs for a --spec: a correct `# conflicts:` line is
# read wherever it is in its file (not first), a misspelt one is refused wherever it is, and a
# pair named is refused. Also the real os/features and os/examples/all.yaml. Exit 0 when all of
# that holds, 1 otherwise. Needs sh, grep, sed, tr and mktemp only.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0

# expect ROOT WANT FEATURE...: WANT is ok (exit 0) or refused (exit 1, with a reason on stderr).
expect() {
    want=$1
    dir=$2
    shift 2
    got=0
    sh "$root/os/conflicts.sh" "$dir" "$@" 2>"$work/err" || got=$?
    case $want:$got in
    ok:0 | refused:1) ;;
    *)
        echo "os-conflicts-test: $* in $dir: wanted $want, exit $got: $(cat "$work/err")" >&2
        failed=1
        ;;
    esac
}

# A fixture root: the feature files named, each with the lines given.
fixture() {
    name=$1
    shift
    rm -rf "$work/$name"
    mkdir -p "$work/$name/os/features"
    for f in gpu-amd-phoenix gpu-nvidia-pascal; do
        echo "# pci: 1002:1900" >"$work/$name/os/features/$f.config"
    done
    printf '%s\n' "$@" >"$work/$name/os/features/all.config"
}

# A correct line that is not the first line of its file.
fixture right \
    "# pci: 10de:*" \
    "# (a comment)" \
    "# conflicts: gpu-amd-phoenix gpu-nvidia-pascal" \
    "CONFIG_MODULES=y"
expect ok "$work/right" all
expect refused "$work/right" all gpu-amd-phoenix
expect refused "$work/right" all gpu-nvidia-pascal

# A misspelt line that is not the first line: refused, though it names no pair in exact form.
fixture misspelt \
    "# pci: 10de:*" \
    "#conflicts: gpu-amd-phoenix" \
    "CONFIG_MODULES=y"
expect refused "$work/misspelt" all
fixture caps \
    "# pci: 10de:*" \
    "# CONFLICTS : gpu-amd-phoenix" \
    "CONFIG_MODULES=y"
expect refused "$work/caps" all

# The real files: all alone is fine, all with a GPU feature it conflicts with is refused, and the
# features of os/examples/all.yaml pass.
expect ok "$root" all
expect refused "$root" all gpu-amd-phoenix
expect refused "$root" all gpu-nvidia-pascal
examples=$(sed -n 's/^features: \[\(.*\)\]/\1/p' "$root/os/examples/all.yaml" | tr -d ',')
[ -n "$examples" ] || { echo "os-conflicts-test: os/examples/all.yaml names no features" >&2; failed=1; }
# shellcheck disable=SC2086 # (the features, split on purpose)
expect ok "$root" $examples

[ "$failed" = 0 ] && echo "os-conflicts-test: ok"
exit "$failed"
