#!/bin/sh
# What a node runs, as its Job's command. It takes CACHE (the node's Volume) and WORK (scratch),
# REPO, COMMIT, BASES (what GitHub has that the bundle builds on, or COMMIT itself), ARGS, IDX, N,
# PART, CAP_MB. Its last line is SUMMARY, then the failures as FAILED lines are above it.
cache=${CACHE:-/cache} work=${WORK:-/work}
mkdir -p "$cache" "$work" && exec 9>"$cache/lock" || exit 1
# (Another run's Job holds this node's cache: say so, then wait for it.)
flock -n 9 || { echo "remote.sh: $(hostname): waiting for another run's Job on this node's cache"; flock 9 || exit 1; }
cd "$cache" || exit 1
# (The caches only grow, and --vm runs keep theirs in this Volume too: each is dropped at CAP_MB.)
for d in target os src/target cargo apt xdg; do
    mb=$(du -sm "$d" 2>/dev/null | cut -f1)
    [ "${mb:-0}" -lt "$CAP_MB" ] || rm -rf "$d"
done
mkdir -p cargo in src || exit 1
warm=cold; [ ! -d target ] || warm=warm
find in -type f -mtime +1 -delete
export CARGO_HOME=$cache/cargo CARGO_TARGET_DIR=$cache/target HOME=$work
t0=$(date +%s)
cd src && { [ -d .git ] || git init -q; } || exit 1
[ "$REPO" = bundle ] || git fetch -q --depth 1 "$REPO" $BASES || { echo "SUMMARY exit=2 why=fetch"; exit 2; }
[ ! -f "../in/$COMMIT.bundle" ] || git bundle unbundle "../in/$COMMIT.bundle" >/dev/null || { echo "SUMMARY exit=2 why=bundle"; exit 2; }
git checkout -q -f --detach "$COMMIT" && git clean -fdxq || { echo "SUMMARY exit=2 why=checkout"; exit 2; }
if ! cargo test $ARGS -- --list --format terse >"$work/raw.txt" 2>"$work/err.txt"; then
    tail -40 "$work/err.txt"; echo "SUMMARY exit=101 why=listing"; exit 101
fi
# (The listing compiles the tests: tb - t0 is the build, the rest of the run the tests.)
tb=$(date +%s)
sed -n "s/: test\$//p" "$work/raw.txt" | LC_ALL=C sort -u >"$work/all.txt"
awk -v N="$N" -v I="$IDX" "$PART" "$work/all.txt" >"$work/mine.txt"
# One test can start several voters on the same disk. Run the shards in parallel
# across workers, but keep two busy clusters off the same worker's disk.
export RUST_TEST_THREADS=1
xargs -r -d "\n" cargo test --no-fail-fast $ARGS -- --exact <"$work/mine.txt" >"$work/out.txt" 2>&1
code=$?; [ "$code" = 0 ] || code=101
sed -n "s/^test \(.*\) \.\.\. FAILED\$/FAILED \1/p" "$work/out.txt"
grep -E -A2 "panicked at|^error" "$work/out.txt" | head -150
echo "SUMMARY exit=$code host=$(hostname) cache=$warm cpus=$(nproc) of=$(wc -l <"$work/all.txt") share=$(wc -l <"$work/mine.txt") $(awk "/^test result:/ { p += \$4; f += \$6; i += \$8 } END { print \"passed=\" p + 0, \"failed=\" f + 0, \"ignored=\" i + 0 }" "$work/out.txt") build=$((tb - t0)) test=$(($(date +%s) - tb)) secs=$(($(date +%s) - t0))"
exit $code
