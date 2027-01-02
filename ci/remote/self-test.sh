# shellcheck shell=sh disable=SC2154 # (part, vm_script and self are ci/remote.sh's)
# `sh ci/remote.sh --self-test`, sourced by it: the bundle, the partition, the Jobs and the merged
# report, offline, with a GitHub made of a folder and a cargo that only lists and prints; and
# --vm's Device, claim, Job, schedule and script.
self_test() {
    t=$(mktemp -d)
    repo=file://$t/gh.git
    trap 'rm -rf "$t"' EXIT
    ok() { echo "ok: $1"; }
    die() { echo "FAIL: $1" >&2; exit 1; }
    # a commit GitHub lacks, on top of two it has (the second the tip of main, one off the first)
    git init -q --bare "$t/gh.git"
    git -C "$t/gh.git" config uploadpack.allowAnySHA1InWant true
    git init -q -b main "$t/w"
    git -C "$t/w" config user.email t@t && git -C "$t/w" config user.name t
    echo one >"$t/w/f" && git -C "$t/w" add f && git -C "$t/w" commit -qm one
    echo two >"$t/w/f" && git -C "$t/w" commit -qam two
    git -C "$t/w" remote add origin "file://$t/gh.git" && git -C "$t/w" push -q origin main
    git -C "$t/w" fetch -q origin
    # (its ci/vm.sh passes alone, if tar would leave a file's owner be, skips skipme as ci/vm.sh
    # skips, and fails the rest)
    mkdir "$t/w/ci"
    # shellcheck disable=SC2016 # (the stub's)
    printf '%s\n' '[ "$1" = --test ] || exit 9' 'case $2 in alone) [ "${TAR_OPTIONS-}" = --no-same-owner ] || { echo "vm.sh: FAIL: tar keeps owners"; exit 1; }; [ "${KITH_VM_NO_TPM_LOG-}" = 1 ] || { echo "vm.sh: FAIL: the Job does not say its firmware has no TPM log"; exit 1; }; [ "${KITH_VM_BUILD_KERNEL-}" = 1 ] || { echo "vm.sh: FAIL: the Job does not allow building the image kernel"; exit 1; }; echo "vm.sh: ok: alone" ;; skipme) echo "skipped: no KVM"; exit 0 ;; *) echo "vm.sh: FAIL: $2"; exit 1 ;; esac' >"$t/w/ci/vm.sh"
    # shellcheck disable=SC2016 # (the stub's)
    printf '%s\n' 'echo "kube.sh $*" >>"$FAKE_RAN"' 'echo "kube.sh: skipped: could not fetch kubectl" >&2' >"$t/w/ci/kube.sh"
    echo three >"$t/w/f" && echo x >"$t/w/g" && git -C "$t/w" add g ci && git -C "$t/w" commit -qam three
    c=$(git -C "$t/w" rev-parse HEAD)
    git -C "$t/gh.git" cat-file -e "$c" 2>/dev/null && die "the test's commit is on GitHub"
    mkdir "$t/send"
    bases=$(cd "$t/w" && bundle "$c" "$t/send")
    [ -f "$t/send/in/$c.bundle" ] || die "no bundle for a commit GitHub lacks"
    [ "$(git -C "$t/w" rev-parse origin/main)" = "$bases" ] || die "bases are not origin/main: $bases"
    [ "$(du -k "$t/send/in/$c.bundle" | cut -f1)" -lt 16 ] || die "the bundle carries more than origin/main..COMMIT"
    ok "a bundle of the one commit GitHub lacks, on $bases"
    # the commit that GitHub has needs no bundle
    : >"$t/none.txt"
    mkdir "$t/send2"
    b2=$(cd "$t/w" && bundle "$(git -C "$t/w" rev-parse origin/main)" "$t/send2")
    [ ! -d "$t/send2/in" ] || die "a pushed commit made a bundle"
    [ "$b2" = "$(git -C "$t/w" rev-parse origin/main)" ] || die "a pushed commit's base is not itself"
    ok "a pushed commit: no bundle, it is fetched"
    # --tree: the working tree as a commit on HEAD, a changed file and an untracked one with it,
    # and neither the index nor the files touched
    echo four >"$t/w/f" && echo new >"$t/w/h" && echo staged >"$t/w/g" && git -C "$t/w" add g && echo secret >"$t/w/id.key" && echo secret >"$t/w/.env"
    mkdir "$t/w/sub" && echo private >"$t/w/sub/staged.key" && echo private >"$t/w/sub/.env.test"
    git -C "$t/w" add sub
    before=$(git -C "$t/w" status --porcelain)
    w=$(cd "$t/w" && tree_commit) || die "--tree made no commit"
    [ "$(git -C "$t/w" rev-parse "$w^")" = "$c" ] || die "the tree's commit is not on HEAD"
    [ "$(git -C "$t/w" show "$w:f")$(git -C "$t/w" show "$w:h")$(git -C "$t/w" show "$w:g")" = fournewstaged ] || die "the tree's commit lacks a changed, untracked or staged file"
    [ "$(git -C "$t/w" ls-tree -r --name-only "$w" -- id.key .env sub)" = "" ] || die "--tree sends a key or an .env file to the nodes"
    [ "$(git -C "$t/w" status --porcelain)" = "$before" ] || die "--tree changed the index or the files: $(git -C "$t/w" status --porcelain)"
    git -C "$t/w" checkout -q -- f g && git -C "$t/w" reset -q && rm "$t/w/h" "$t/w/id.key" "$t/w/.env" && echo x >"$t/w/g"
    ok "--tree: the working tree, untracked files too (no key or .env), as a commit on HEAD; index and files left as they were"
    # a fake cargo: --list prints $FAKE_LIST as terse libtest does; a run prints a line a name
    mkdir "$t/bin"
    cat >"$t/bin/cargo" <<'EOF'
#!/bin/sh
case "$*" in *--list*) sed 's/$/: test/' "$FAKE_LIST"; echo; echo "$(wc -l <"$FAKE_LIST") tests, 0 benchmarks"; exit 0 ;; esac
printf '%s\n' "${RUST_TEST_THREADS-unset}" >"$WORK/threads"
while [ "$1" != --exact ]; do shift; done; shift; f=0
for x in "$@"; do
    echo "$x" >>"$FAKE_RAN"
    if [ "$x" = "$FAKE_FAIL" ]; then f=1; echo "test $x ... FAILED"; echo "thread panicked at src/x.rs:1:1:"; else echo "test $x ... ok"; fi
done
echo "test result: $([ $f = 0 ] && echo ok || echo FAILED). $(($# - f)) passed; $f failed; 0 ignored; 0 measured; 0 filtered out"
exit $f
EOF
    chmod +x "$t/bin/cargo"
    # names with spaces, brackets, a repeat (as two test binaries can have) and a doctest
    printf '%s\n' a::b c::d 'src/lib.rs - f (line 3)' e::[x] a::b mod::case_1 mod::case_2 z::long_name_here q r s t u v >"$t/list"
    sort -u "$t/list" >"$t/uniq"
    for n in 1 2 3 5; do
        : >"$t/joined"
        i=0
        while [ "$i" -lt "$n" ]; do
            awk -v N="$n" -v I="$i" "$part" "$t/uniq" >>"$t/joined"
            i=$((i + 1))
        done
        [ "$(sort "$t/joined")" = "$(cat "$t/uniq")" ] || die "N=$n: the shares do not cover each test once"
    done
    ok "shares of 1, 2, 3 and 5 nodes cover each listed test exactly once"
    # the Job of each of three nodes, run here against the folder: each runs its share only
    mkdir "$t/dir" && cp -R "$t/send/in" "$t/dir/in"
    : >"$t/ran"
    i=0
    for node in n1 n2 n3; do
        echo "$node" >"$t/dir/$i.node"
        # Some shells interpret backslashes in echo, including the JSON escapes in the Job script.
        j=$(job_json "j$i" "$node" "$i" 3 "$c" "$bases" "--workspace")
        printf '%s\n' "$j" | jq -e --arg v "ci-$node" '.[0] | .kind == "Job" and (.spec.template.containers[0].volumeMounts | map(.volume) | index($v)) != null' >/dev/null || die "Job $i names no Volume ci-$node"
        printf '%s\n' "$j" | jq -e --arg i "$i" '.[0].spec.template.containers[0].env | (map(select(.name == "IDX" and .value == $i)) | length == 1) and (map(select(.name == "N" and .value == "3")) | length == 1)' >/dev/null || die "Job $i has no share"
        printf '%s\n' "$j" | jq -e '.[0].spec.template.priority == "idle"' >/dev/null || die "Job $i is not idle: the node's own work does not come first"
        script=$(printf '%s\n' "$j" | jq -r '.[0].spec.template.containers[0].command[2]')
        # shellcheck disable=SC2030 # (the PATH is the subshell's: the node's)
        out=$(
            export CACHE="$t/cache$i" WORK="$t/work$i" REPO="file://$t/gh.git" COMMIT="$c" BASES="$bases" ARGS="--workspace" \
                IDX="$i" N=3 PART="$part" CAP_MB=100 PATH="$t/bin:$PATH" FAKE_LIST="$t/list" FAKE_RAN="$t/ran" FAKE_FAIL=mod::case_2
            mkdir -p "$CACHE/in" && cp "$t/dir/in/"* "$CACHE/in/"
            unset RUST_TEST_THREADS
            sh -c "$script" 2>&1
        ) || true
        echo "$out" >"$t/dir/$i.log"
        echo failed >"$t/dir/$i.state"
        [ "$(cat "$t/cache$i/src/g")" = x ] || die "node $i did not check out the unpushed commit"
        [ "$(cat "$t/work$i/threads")" = 1 ] || die "node $i did not run its tests one at a time"
        i=$((i + 1))
    done
    [ "$(sort "$t/ran")" = "$(cat "$t/uniq")" ] || die "the three nodes did not run each test once: $(sort "$t/ran" | tr '\n' ' ')"
    grep -Eq '^SUMMARY exit=[0-9]+ .* build=[0-9]+ test=[0-9]+ secs=[0-9]+$' "$t/dir/0.log" || die "the SUMMARY does not split build from test seconds: $(cat "$t/dir/0.log")"
    ok "a Job on each of 3 nodes checked out the unpushed commit and ran its share: each test once; its SUMMARY splits build and test seconds"
    # a --fan Job drops each cache folder over CAP_MB too, --vm's as well, and says that it built cold; under it all stay
    for cap in 100 1; do
        for d in target os cargo apt xdg; do mkdir -p "$t/cache0/$d" && head -c 2097152 /dev/zero >"$t/cache0/$d/big"; done
        out=$(
            export CACHE="$t/cache0" WORK="$t/work-cap$cap" REPO="file://$t/gh.git" COMMIT="$c" BASES="$bases" ARGS="--workspace" \
                IDX=0 N=3 PART="$part" CAP_MB="$cap" PATH="$t/bin:$PATH" FAKE_LIST="$t/list" FAKE_RAN="$t/ran-cap" FAKE_FAIL=''
            sh -c "$script" 2>&1
        ) || die "--fan with CAP_MB=$cap failed: $out"
        case $cap in 100) want=warm ;; *) want=cold ;; esac
        echo "$out" | grep -q "^SUMMARY exit=0 .* cache=$want " || die "--fan with CAP_MB=$cap does not say cache=$want: $out"
        for d in target os cargo apt xdg; do
            if [ "$cap" = 100 ]; then [ -e "$t/cache0/$d/big" ] || die "--fan: $d under CAP_MB was dropped"
            else [ ! -e "$t/cache0/$d/big" ] || die "--fan: $d over CAP_MB was kept"; fi
        done
    done
    ok "--fan: each cache folder is dropped over CAP_MB and kept under it"
    : >"$t/dir/failures.txt"
    rep=$(report "$t/dir" 3) && die "a failing test gave exit 0"
    printf '%s\n' "$rep" | grep -qE '^FAILED: n[123]: mod::case_2$' || die "the report does not name node and test: $rep"
    [ "$(printf '%s\n' "$rep" | grep -c '^FAILED: ')" = 1 ] || die "the report names more than the one failure"
    ok "one merged report names the node and test of the failure, and fails"
    # --vm: a Device of the node's /dev/kvm that namespace ci alone may claim, a shared claim of it,
    # and a Job that names the claim and runs as 1000 with no field of the Job's security beyond fan's
    d=$(dev_json n1)
    printf '%s\n' "$d" | jq -e '.[0] | .kind == "Device" and .metadata.name == "ci-kvm-n1" and .spec == {node: "n1", class: "other", path: "/dev/kvm"} and .metadata.labels["kith.dev/node"] == "n1" and .metadata.labels["kith.dev/namespaces"] == "ci"' >/dev/null || die "no Device of n1's /dev/kvm for ci alone: $d"
    printf '%s\n' "$d" | jq -e '.[1] | .kind == "DeviceClaim" and .metadata.name == "ci-kvm-n1" and .spec == {device: "ci-kvm-n1", access: "shared"}' >/dev/null || die "no shared claim of it: $d"
    j=$(vm_job_json j n1 alone "$c" "$bases")
    printf '%s\n' "$j" | jq -e '.[0].spec.template.priority == "idle"' >/dev/null || die "VM Job does not yield to the node's own work"
    printf '%s\n' "$j" | jq -e '.[0].spec.template | .deviceClaims == ["ci-kvm-n1"] and (.containers[0] | .runAsUser == 1000 and (keys - ["name", "image", "runAsUser", "userNamespaces", "env", "volumeMounts", "command"]) == [] and (.volumeMounts | map(.volume) | index("ci-n1")) != null and (.env | map(select(.name == "TEST" and .value == "alone")) | length == 1))' >/dev/null || die "the Job does not claim ci-kvm-n1 as 1000: $j"
    printf '%s\n' "$j" | jq -e --arg cap "$cache_mb" '.[0].spec.template.containers[0].env | map(select(.name == "CAP_MB" and .value == $cap)) | length == 1' >/dev/null || die "the --vm Job has no CAP_MB for its cache: $j"
    ok "--vm: a Device of each node's /dev/kvm, a shared claim, and a Job that names it, as 1000, with the cache's cap"
    # Check the packages the Job actually receives. The standard build has a tool loop
    # and a separate check for bc and mcopy. Signing tools are only used with --secure-boot.
    packages=$(printf '%s\n' "$j" | jq -er '.[0].spec.template.containers[0].env[] | select(.name == "PKGS").value')
    tools=$(sed -n 's/^for tool in \(.*\); do$/\1/p' "$here/../os/build.sh")
    [ -n "$tools" ] || die "cannot find the standard tool list in os/build.sh"
    for tool in bc mcopy $tools; do
        case $tool in
        cargo | gcc | make | flock | objdump | objcopy) continue ;; # In the Rust build image.
        mcopy) package=mtools ;;
        sfdisk) package=fdisk ;;
        mksquashfs) package=squashfs-tools ;;
        veritysetup) package=cryptsetup-bin ;;
        mkfs.vfat) package=dosfstools ;;
        mkfs.ext4) package=e2fsprogs ;;
        qemu-img) package=qemu-utils ;;
        *) package=$tool ;;
        esac
        case " $packages " in
        *" $package "*) ;;
        *) die "VM Job needs $package for os/build.sh ($tool)" ;;
        esac
    done
    ok "--vm: the Job installs the tools needed to build the standard OS image"
    # a test name that is a glob is refused by what it says, not by the files it would match here
    code=0
    (cd "$t/w" && vm '*' HEAD) >/dev/null 2>&1 || code=$?
    [ "$code" = 64 ] || die "--vm '*' was not refused as no test name (exit $code)"
    ok "--vm: a name that is a glob is refused, not expanded to the files of the folder it runs in"
    # the report prints a SUMMARY line as it prints the rest of a log: no control characters from a Job
    mkdir "$t/rep" && echo n1 >"$t/rep/0.node" && echo succeeded >"$t/rep/0.state" && : >"$t/rep/failures.txt"
    printf 'SUMMARY exit=0 test=x why=\033[31mred\007 %s\n' '\0033[32m' >"$t/rep/0.log"
    rep=$(report "$t/rep" 1) || die "a passing SUMMARY gave a failing report"
    [ -z "$(printf '%s\n' "$rep" | tr -d '[:print:]\n\t')" ] || die "the report carries a control character of the Job's log"
    printf '%s\n' "$rep" | grep -qxF 'n1: exit=0 test=x why=[31mred \0033[32m' || die "the SUMMARY is not in the report: $rep"
    ok "the merged report holds no control character of a Job's SUMMARY"
    # all that a run applies and asks for, fan's and --vm's, is in namespace ci: the API stubbed
    : >"$t/applied" && : >"$t/paths" && mkdir "$t/ns"
    # shellcheck disable=SC2030,SC2034,SC2317 # (the stubs are the subshell's)
    (
        api() {
            echo "$1" >>"$t/paths"
            case $1 in
            apply) cat >>"$t/applied" ;;
            volumes/*) cat >/dev/null ;;
            resources/Device/ci-kvm-n3) echo '{"kind": "Device", "metadata": {"name": "ci-kvm-n3", "labels": {"kith.dev/namespaces": "ci"}}, "spec": {"node": "n3", "path": "/dev/kvm"}}' ;;
            resources/Device/ci-kvm-n4) echo '{"kind": "Device", "metadata": {"name": "ci-kvm-n4", "labels": {"kith.dev/namespaces": "ci,default"}}, "spec": {"node": "n4", "path": "/dev/kvm"}}' ;;
            resources/Device/*) echo '{"error": "no such resource"}' ;;
            resources/*) echo '{"status": {"state": "succeeded"}}' ;;
            logs/*) echo '{"data": "SUMMARY exit=0"}' ;;
            esac
        }
        sleep() { :; }
        timeout=1
        mkdir "$t/ns/in" && : >"$t/ns/in/x.bundle"
        one n1 0 3 "$c" "$bases" --workspace "$t/ns"
        one n2 1 3 "$c" "$bases" "" "$t/ns" alone
        one n3 2 3 "$c" "$bases" "" "$t/ns" alone
        one n4 3 4 "$c" "$bases" "" "$t/ns" alone
    ) || die "one, its API stubbed, failed"
    [ "$(jq -s -r 'add | map(select(.kind == "Device") | .metadata.name) | join(",")' "$t/applied")" = ci-kvm-n2,ci-kvm-n4 ] || die "a Device was applied that is right already, or not applied that is absent or wrong (granted past ci): $(cat "$t/applied")"
    [ "$(jq -s -r 'add | map(select(.kind == "DeviceClaim") | .metadata.name) | join(",")' "$t/applied")" = ci-kvm-n2,ci-kvm-n3,ci-kvm-n4 ] || die "a claim is not applied each run"
    jq -s -e 'add | length == 13 and all(if .kind == "Device" then .metadata.labels["kith.dev/namespaces"] == "ci" and .metadata.namespace == null else .metadata.namespace == "ci" end)' "$t/applied" >/dev/null || die "an object applied outside namespace ci: $(cat "$t/applied")"
    ! grep -vE '^(apply|resources/Device/ci-kvm-n[0-9]+|(resources/Job|logs/Job|volumes)/ci/.)' "$t/paths" || die "an API path outside namespace ci"
    ok "every object a run applies (Volume, Job, claim) is in namespace ci; the Device is granted to ci alone, and applied only where it is absent or wrong"
    # a Job still pending after a while is given up on, with the claim's own word of why (the claim of
    # /dev/kvm that no node can give, say), not waited on for the hour
    : >"$t/paths" && mkdir "$t/pend" && mkdir "$t/pend/in" && : >"$t/pend/in/x.bundle"
    # shellcheck disable=SC2030,SC2034,SC2317 # (the stubs are the subshell's)
    (
        api() {
            echo "$1" >>"$t/paths"
            case $1 in
            apply | volumes/*) cat >/dev/null ;;
            resources/Device/*) echo '{"kind": "Device"}' ;;
            resources/DeviceClaim/ci/ci-kvm-n1) echo '{"status": {"message": "no Device ci-kvm-n1 is free"}}' ;;
            resources/Job/*) echo '{"status": {}}' ;;
            logs/*) echo '{"data": null}' ;;
            esac
        }
        sleep() { :; }
        timeout=3600 pending=60
        one n1 0 1 "$c" "$bases" "" "$t/pend" alone
    ) || die "one, its Job pending, failed"
    grep -q 'still pending after .* s: no Device ci-kvm-n1 is free' "$t/pend/0.log" || die "a Job pending for ever has no claim's message in its log: $(cat "$t/pend/0.log")"
    [ "$(grep -c '^resources/Job/ci/.*' "$t/paths")" -lt 10 ] || die "a pending Job was waited on far past its time: $(grep -c '^resources/Job' "$t/paths") asks"
    ok "a Job still pending after a while fails at once with the claim's message, not after the hour"
    # a fan Job queues behind another run's on its node: not cut at the pending time, only at its timeout
    : >"$t/paths" && mkdir "$t/pend2"
    # shellcheck disable=SC2030,SC2034,SC2317 # (the stubs are the subshell's)
    (
        api() {
            case $1 in
            apply | volumes/*) cat >/dev/null ;;
            resources/Job/*) echo '{"status": {}}' ;;
            logs/*) echo '{"data": null}' ;;
            esac
        }
        sleep() { :; }
        timeout=300 pending=60
        one n1 0 1 "$c" "$bases" "" "$t/pend2"
    ) || die "one, a fan Job pending, failed"
    ! grep -q 'still pending' "$t/pend2/0.log" || die "a fan Job was cut at the pending time: $(cat "$t/pend2/0.log")"
    grep -q 'no end after' "$t/pend2/0.log" || die "a fan Job pending was not held to its timeout: $(cat "$t/pend2/0.log")"
    # the two numbers go into arithmetic and a Job's env: not digits, refused
    for v in KITH_REMOTE_PENDING KITH_REMOTE_CACHE_MB; do
        code=0
        env "$v=1;x" sh "$self" --vm alone HEAD >/dev/null 2>&1 || code=$?
        [ "$code" = 64 ] || die "$v=1;x was not refused (exit $code)"
    done
    code=0
    env KITH_REMOTE_PENDING=0 sh "$self" --vm alone HEAD >/dev/null 2>&1 || code=$?
    [ "$code" = 64 ] || die "KITH_REMOTE_PENDING=0 was not refused (exit $code)"
    ok "a fan Job is held to its timeout, not the pending time; a setting that is not a whole number, or a pending time of 0, is refused"
    # one test per node at a time, each test once: the cluster's answers stubbed, one as it is (a
    # Job named ci-NODE-COMMIT-TEST-TIME starts at its apply and ends at its log)
    : >"$t/sched"
    # shellcheck disable=SC2030,SC2034,SC2317 # (the stubs and names are the subshell's)
    rep=$(
        cd "$t/w" || exit 1
        api() {
            case $1 in
            resources) echo '[{"kind": "Node", "metadata": {"name": "n2"}, "status": {"state": "ready"}}, {"kind": "Node", "metadata": {"name": "n1"}, "status": {"state": "ready"}}]' ;;
            apply) jq -r '.[] | select(.kind == "Job") | .metadata.name | split("-") | "start \(.[1]) \(.[3])"' >>"$t/sched" ;;
            volumes/*) cat >/dev/null ;;
            resources/*) echo '{"status": {"state": "succeeded"}}' ;;
            logs/*)
                echo "${1##*/}" | awk -F- '{print "end", $2, $4}' >>"$t/sched"
                echo "${1##*/}" | awk -F- '{print "{\"data\": \"SUMMARY exit=0 test=" $4 "\"}"}'
                ;;
            esac
        }
        sleep() { :; }
        timeout=1
        KITH_REMOTE=a:1 KITH_REMOTE_CREDS=$t
        vm a,b,c,d,e HEAD
    ) || die "--vm, every test passing, failed: $rep"
    [ "$(sed -n 's/^start //p' "$t/sched" | sort)" = "$(printf '%s\n' 'n1 a' 'n1 c' 'n1 e' 'n2 b' 'n2 d')" ] || die "the tests were not spread one each over n1, n2: $(cat "$t/sched")"
    for node in n1 n2; do
        [ "$(grep " $node " "$t/sched" | cut -d' ' -f1 | uniq -c | awk '$1 != 1' | wc -l)" = 0 ] || die "$node ran two tests at once: $(cat "$t/sched")"
    done
    printf '%s\n' "$rep" | grep -q '^result: all passed$' || die "no merged result: $rep"
    ok "--vm: tests spread over the nodes, one at a time on each, every one once, one merged result"
    # the Job's script, run here: the root and mounts of a user namespace stubbed, a ci/vm.sh in the
    # commit that passes alone, skips skipme and fails broken: a skip fails the run as a failure does
    cat >"$t/bin/unshare" <<'EOF'
#!/bin/sh
while case $1 in -*) true ;; *) false ;; esac; do shift; done
exec "$@"
EOF
    printf '#!/bin/sh\nshift\nexec "$@"\n' >"$t/bin/chroot"
    printf '#!/bin/sh\nexit 0\n' >"$t/bin/mount"
    for x in apt-get rustup; do
        # shellcheck disable=SC2016 # (the stub's)
        printf '#!/bin/sh\necho "%s $*" >>"$FAKE_RAN"\n' "$x" >"$t/bin/$x"
    done
    chmod +x "$t/bin/unshare" "$t/bin/chroot" "$t/bin/mount" "$t/bin/apt-get" "$t/bin/rustup"
    mkdir -p "$t/from/etc" "$t/from/usr" "$t/vm"
    # The two real Job scripts must work from a snapshot with no upstream or prior checkout.
    # shellcheck disable=SC2030,SC2031,SC2034 # local to this run
    (
        cd "$t/w" || exit 1
        git update-ref -d refs/remotes/origin/main
        repo=bundle
        start "$w"
        [ -z "$bases" ] || die "a snapshot needs a fetch"
        [ "$(git rev-list --count "$commit")" = 1 ] || die "the snapshot includes history"
        export REPO="$repo" COMMIT="$commit" BASES="$bases" PATH="$t/bin:$PATH" CAP_MB=100
        export FAKE_LIST="$t/list" FAKE_RAN="$t/ran" PART="$part" IDX=0 N=1 ARGS=--workspace
        export FROM="$t/from" TEST=alone SCRIPT="$vm_script" PKGS=qemu
        for mode in fan vm; do
            export CACHE="$t/cold-$mode" WORK="$t/work-$mode"
            mkdir -p "$CACHE" && cp -R "$dir/in" "$CACHE/"
            case $mode in
                fan) sh -c "$job_script" ;;
                vm) sh -c "$vm_script" ;;
            esac || die "$mode could not use a standalone bundle"
            [ "$(git -C "$CACHE/src" rev-parse 'HEAD^{tree}')" = "$(git rev-parse "$w^{tree}")" ] || die "$mode checked out a different tree"
        done
    )
    ok "both Job scripts check out the exact snapshot on cold workers without fetching source"
    : >"$t/ran" && : >"$t/vm/failures.txt"
    # (2 MB in each cache folder, over the cap of 1 MB the first run gives: all gone before the test runs)
    mkdir -p "$t/vc/target" "$t/vc/os" "$t/vc/src/target"
    for d in target os src/target cargo apt xdg; do mkdir -p "$t/vc/$d" && head -c 2097152 /dev/zero >"$t/vc/$d/big"; done
    i=0
    for x in alone skipme broken; do
        echo "n$((i + 1))" >"$t/vm/$i.node" && echo succeeded >"$t/vm/$i.state"
        code=0
        # shellcheck disable=SC2030,SC2031 # (the PATH is the subshell's: the node's)
        (
            export CACHE="$t/vc" WORK="$t/vw$i" REPO="file://$t/gh.git" COMMIT="$c" BASES="$bases" TEST="$x" PKGS="qemu socat" \
                FROM="$t/from" SCRIPT="$vm_script" PATH="$t/bin:$PATH" FAKE_RAN="$t/ran" CAP_MB=1
            mkdir -p "$CACHE/in" && cp "$t/dir/in/"* "$CACHE/in/"
            sh -c "$SCRIPT"
        ) >"$t/vm/$i.log" 2>&1 || code=$?
        case $x in alone) [ "$code" = 0 ] ;; *) [ "$code" != 0 ] ;; esac || die "--vm $x: exit $code: $(cat "$t/vm/$i.log")"
        i=$((i + 1))
    done
    grep -q '^SUMMARY exit=3 test=skipme .*why=skipped: no KVM$' "$t/vm/1.log" || die "a skip is not exit 3 with its reason: $(cat "$t/vm/1.log")"
    [ "$(grep -c '^apt-get .* install .*qemu socat' "$t/ran")" = 1 ] || die "the tools were not installed once, then kept: $(cat "$t/ran")"
    rep=$(report "$t/vm" 3) && die "a skipped test gave exit 0: $rep"
    for x in 'n2: skipme' 'n3: broken'; do
        printf '%s\n' "$rep" | grep -qx "FAILED: $x" || die "the report does not name $x: $rep"
    done
    ! printf '%s\n' "$rep" | grep -q '^FAILED: n1' || die "the test that passed is named failed: $rep"
    ok "--vm: a skipped test fails the run as a failed one does, named with its node; the tools installed once and kept; tar leaves owners be"
    for d in target os src/target cargo apt xdg; do [ ! -e "$t/vc/$d/big" ] || die "--vm: $d over CAP_MB was kept"; done
    [ -s "$t/vc/ci-nocow.so" ] || die "--vm: no shim was built"
    [ -z "$(ls "$t"/vc/ci-nocow.so.* 2>/dev/null)" ] || die "--vm: the shim's temporary file was left: $(ls "$t"/vc)"
    # (under the cap, or with no CAP_MB, it stays; src/target is not in this check, as this test's checkout has no .gitignore and git clean takes it)
    mkdir -p "$t/vc/target" "$t/vc/os" && head -c 2097152 /dev/zero >"$t/vc/target/big" && head -c 2097152 /dev/zero >"$t/vc/os/big"
    # shellcheck disable=SC2030,SC2031 # (the PATH is the subshell's: the node's)
    (
        export CACHE="$t/vc" WORK="$t/vw9" REPO="file://$t/gh.git" COMMIT="$c" BASES="$bases" TEST=alone PKGS="qemu socat" \
            FROM="$t/from" SCRIPT="$vm_script" PATH="$t/bin:$PATH" FAKE_RAN="$t/ran"
        unset CAP_MB
        sh -c "$SCRIPT"
    ) >"$t/vm/9.log" 2>&1 || die "--vm: a run with no CAP_MB failed: $(cat "$t/vm/9.log")"
    [ -e "$t/vc/target/big" ] || die "--vm: a target folder was dropped with no CAP_MB set"
    [ -e "$t/vc/os/big" ] || die "--vm: an os cache was dropped with no CAP_MB set"
    # (a CAP_MB that is not a whole number ends the Job at the start, with exit 2, and runs nothing)
    # shellcheck disable=SC2030,SC2031 # (the PATH is the subshell's: the node's)
    (
        export CACHE="$t/vc" WORK="$t/vw7" REPO="file://$t/gh.git" COMMIT="$c" BASES="$bases" TEST=alone PKGS="qemu socat" \
            FROM="$t/from" SCRIPT="$vm_script" PATH="$t/bin:$PATH" FAKE_RAN="$t/ran" CAP_MB='1;x'
        sh -c "$SCRIPT"
    ) >"$t/vm/7.log" 2>&1 && die "--vm: a CAP_MB that is not digits was accepted"
    grep -q '^SUMMARY exit=2 test=alone .*why=CAP_MB$' "$t/vm/7.log" || die "--vm: a bad CAP_MB is not exit 2 with its reason: $(cat "$t/vm/7.log")"
    # a gcc that leaves half a file and fails: the shim is not there to be taken for built next time
    # shellcheck disable=SC2016 # (the stub's)
    printf '#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\necho half >"$2"\nexit 1\n' >"$t/bin/gcc" && chmod +x "$t/bin/gcc"
    mkdir "$t/vg"
    # shellcheck disable=SC2030,SC2031 # (the PATH is the subshell's: the node's)
    (
        export CACHE="$t/vg" WORK="$t/vw8" TEST=alone SCRIPT="$vm_script" PATH="$t/bin:$PATH"
        sh -c "$SCRIPT" vm run
    ) >"$t/vm/8.log" 2>&1 && die "--vm: a failing gcc did not fail the run"
    [ -z "$(ls "$t"/vg/ci-nocow.so* 2>/dev/null)" ] || die "--vm: half a shim was left after gcc failed: $(ls "$t/vg")"
    rm -f "$t/bin/gcc"
    ok "--vm: the cache's target folder is dropped over CAP_MB and kept under it; the shim is built to a temporary name and moved, none left on a failed build"
    # api sends a request again when the connection is reset (curl 56), up to three times, and reports the reset
    # when it keeps coming; the stub curl counts its calls
    mkdir "$t/cr" && cat >"$t/cr/curl" <<'EOF'
#!/bin/sh
n=$(cat "$FAKE_N" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" >"$FAKE_N"
if [ "$n" -le "$FAKE_RESETS" ]; then echo "curl: (56) Recv failure: Connection reset by peer" >&2; exit 56; fi
echo '{"ok": true}'
EOF
    chmod +x "$t/cr/curl"
    : >"$t/n"
    out=$(
        export PATH="$t/cr:$PATH" FAKE_N="$t/n" FAKE_RESETS=2
        sleep() { :; }
        creds=$t addr=127.0.0.1 port=7443 api resources
    ) || die "api gave up on a reset that came twice"
    [ "$out" = '{"ok": true}' ] && [ "$(cat "$t/n")" = 3 ] || die "api did not send it again until it was answered: $out after $(cat "$t/n") tries"
    : >"$t/n"
    err=$(
        export PATH="$t/cr:$PATH" FAKE_N="$t/n" FAKE_RESETS=99
        sleep() { :; }
        creds=$t addr=127.0.0.1 port=7443 api resources 2>&1 >/dev/null
    ) && die "api answered a reset that kept coming"
    [ "$(cat "$t/n")" = 4 ] || die "api did not stop after three sends again: $(cat "$t/n") tries"
    echo "$err" | grep -q 'Connection reset' || die "api's failure does not say what curl said: $err"
    ok "api sends a reset request again, up to three times, and reports the reset when it keeps coming"
    # --vm: a hyphenated test is run when ci/vm.sh of the commit lists it, its Job's name is at most 63 characters,
    # and a name it does not list is refused before any Job is made (no api call: the refusal comes first)
    git init -q -b main "$t/kn" && mkdir "$t/kn/ci" && git -C "$t/kn" config user.email t@t && git -C "$t/kn" config user.name t
    printf '%s\n' "vm_test_known='" '    alone' '    modules-state' '    modules-state-update' "'" >"$t/kn/ci/vm.sh"
    git -C "$t/kn" add ci && git -C "$t/kn" commit -qm known && git -C "$t/kn" update-ref refs/remotes/origin/main HEAD
    : >"$t/jobnames"
    rep=$(
        cd "$t/kn" || exit 1
        # shellcheck disable=SC2030,SC2034,SC2317 # (the stubs are the subshell's)
        api() {
            case $1 in
            resources) echo '[{"kind": "Node", "metadata": {"name": "abcdefghijklmnopqrst"}, "status": {"state": "ready"}}]' ;;
            apply) jq -r '.[] | select(.kind == "Job") | .metadata.name' >>"$t/jobnames" ;;
            volumes/*) cat >/dev/null ;;
            resources/*) echo '{"status": {"state": "succeeded"}}' ;;
            logs/*) echo '{"data": "SUMMARY exit=0"}' ;;
            esac
        }
        sleep() { :; }
        timeout=1 KITH_REMOTE=a:1 KITH_REMOTE_CREDS=$t vm modules-state,modules-state-update HEAD
    ) || die "--vm of two names that ci/vm.sh lists failed: $rep"
    [ -z "$(awk 'length($0) > 63' "$t/jobnames")" ] || die "a Job name is over 63 characters: $(cat "$t/jobnames")"
    grep -Eq '^ci-abcdefghijklmnopqrst-.{8}-modules-state-[0-9]{10}$' "$t/jobnames" || die "no Job for modules-state: $(cat "$t/jobnames")"
    grep -Eq '^ci-abcdefghijklmnopqrst-.{8}-modules-state-up-[0-9]{10}$' "$t/jobnames" || die "no Job for modules-state-update: $(cat "$t/jobnames")"
    code=0
    (cd "$t/kn" && vm modules-stat HEAD) >/dev/null 2>&1 || code=$?
    [ "$code" = 64 ] || die "--vm: a name ci/vm.sh does not list was not refused (exit $code)"
    ok "--vm: hyphenated names ci/vm.sh lists run, with Job names of 63 characters at most; a name it does not list is refused before any Job"
    # a Job's state is printed as it changes, with the seconds it took to change
    mkdir "$t/poll" && mkdir "$t/poll/in" && : >"$t/poll/in/x.bundle"
    printf '%s\n' running running succeeded >"$t/states"
    (
        # shellcheck disable=SC2030,SC2034,SC2317 # (the stubs are the subshell's)
        api() {
            case $1 in
            apply | volumes/*) cat >/dev/null ;;
            resources/Job/*)
                s=$(sed -n 1p "$t/states")
                sed -i 1d "$t/states"
                echo "{\"status\": {\"state\": \"${s:-succeeded}\"}}" ;;
            logs/*) echo '{"data": "SUMMARY exit=0"}' ;;
            esac
        }
        sleep() { :; }
        timeout=300 one n1 0 1 "$c" "$bases" "" "$t/poll"
    ) 2>"$t/poll.err" || die "one, with a Job that runs, failed: $(cat "$t/poll.err")"
    grep -q 'n1: running after 15 s$' "$t/poll.err" && grep -q 'n1: succeeded after 45 s$' "$t/poll.err" || die "a Job's states are not printed as they change: $(cat "$t/poll.err")"
    ok "a Job's state is printed as it changes, with the seconds it took"
    # a poll that fails, or is answered with an error, keeps the last state: a --vm Job that runs is not taken
    # for one that nothing placed, and is waited for to its end
    mkdir "$t/pf"
    printf '%s\n' running running down error running succeeded >"$t/states"
    (
        # shellcheck disable=SC2030,SC2034,SC2317 # (the stubs are the subshell's)
        api() {
            case $1 in
            apply | volumes/*) cat >/dev/null ;;
            resources/DeviceClaim/*) echo '{}' ;;
            resources/Job/*)
                [ "${2-}" != -X ] || return 0
                s=$(sed -n 1p "$t/states")
                sed -i 1d "$t/states"
                case $s in
                down) return 28 ;;
                error) echo '{"error": "no leader"}' ;;
                *) echo "{\"status\": {\"state\": \"$s\"}}" ;;
                esac ;;
            logs/*) echo '{"data": "SUMMARY exit=0"}' ;;
            esac
        }
        sleep() { :; }
        timeout=300 pending=30 one n1 0 1 "$c" "$bases" "" "$t/pf" alone
    ) 2>"$t/pf.err" || die "one, with a poll that fails, failed: $(cat "$t/pf.err")"
    [ "$(cat "$t/pf/0.state")" = succeeded ] || die "a failed poll ended the wait for a Job that runs: $(cat "$t/pf/0.log")"
    ! grep -q 'pending after' "$t/pf.err" || die "a failed poll is printed as a state: $(cat "$t/pf.err")"
    ok "a poll that fails keeps the Job's last state"
    # a Job's log that cannot be fetched is said so in the node's log, not left empty
    mkdir "$t/lf" && mkdir "$t/lf/in" && : >"$t/lf/in/x.bundle"
    (
        # shellcheck disable=SC2030,SC2034,SC2317 # (the stubs are the subshell's)
        api() {
            case $1 in
            apply | volumes/*) cat >/dev/null ;;
            resources/Job/*) echo '{"status": {"state": "succeeded"}}' ;;
            logs/*) return 56 ;;
            esac
        }
        sleep() { :; }
        timeout=300 one n1 0 1 "$c" "$bases" "" "$t/lf"
    ) 2>/dev/null || die "one, with its log out of reach, failed"
    grep -q 'the log of .* could not be fetched' "$t/lf/0.log" || die "a log out of reach is empty, not said so: $(cat "$t/lf/0.log")"
    ok "a Job's log that cannot be fetched is said so in the node's log"
    # a node's cache held by another run: the Job says it waits, then runs once the lock is free, fan's and --vm's alike
    for mode in fan vm; do
        mkdir -p "$t/lk-$mode/in" && cp "$t/dir/in/"* "$t/lk-$mode/in/" || die "no bundle for the lock test"
        (exec 9>"$t/lk-$mode/lock" && flock 9 && : >"$t/lk-$mode.held" && sleep 1) &
        holder=$!
        until [ -f "$t/lk-$mode.held" ] || ! kill -0 "$holder" 2>/dev/null; do sleep 0.1; done
        [ -f "$t/lk-$mode.held" ] || die "$mode: the lock holder did not take the lock"
        if [ "$mode" = fan ]; then script=$job_script; else script=$vm_script; fi
        (
            export CACHE="$t/lk-$mode" WORK="$t/lkw-$mode" REPO="file://$t/gh.git" COMMIT="$c" BASES="$bases" ARGS=--workspace \
                IDX=0 N=1 PART="$part" CAP_MB=100 PATH="$t/bin:$PATH" FAKE_LIST="$t/list" FAKE_RAN="$t/ran" \
                TEST=alone SCRIPT="$vm_script" PKGS=qemu FROM="$t/from"
            sh -c "$script"
        ) >"$t/lk-$mode.out" 2>&1 || true
        wait "$holder"
        grep -q 'waiting for another run' "$t/lk-$mode.out" || die "$mode did not say it waits for the lock: $(cat "$t/lk-$mode.out")"
        grep -q '^SUMMARY exit=0 ' "$t/lk-$mode.out" || die "$mode did not run once the lock was free: $(cat "$t/lk-$mode.out")"
    done
    ok "a Job waiting for its node's cache lock says so, then runs (fan and --vm)"
    # rollout and kube: what a machine of one's own has, the Job makes first
    # shellcheck disable=SC2016 # (the stub's)
    printf '#!/bin/sh\necho "cargo $*" >>"$FAKE_RAN"\n' >"$t/bin/cargo" && chmod +x "$t/bin/cargo"
    for x in rollout kube; do
        # shellcheck disable=SC2030,SC2031 # (as above)
        (
            export CACHE="$t/vc" WORK="$t/vw$x" REPO="file://$t/gh.git" COMMIT="$c" BASES="$bases" TEST="$x" PKGS="qemu socat" \
                FROM="$t/from" SCRIPT="$vm_script" PATH="$t/bin:$PATH" FAKE_RAN="$t/ran"
            sh -c "$SCRIPT"
        ) >"$t/vm/$x.log" 2>&1 || true
    done
    grep -qx 'cargo build -q -p kith-cli --bin kith --target-dir target' "$t/ran" || die "rollout's kith was not built where its test runs it: $(cat "$t/ran")"
    grep -qx 'kube.sh --vm' "$t/ran" || die "kube did not go by ci/kube.sh --vm (which fetches kubectl and helm): $(cat "$t/ran")"
    grep -q '^SUMMARY exit=3 test=kube .*why=kube.sh: skipped: could not fetch kubectl$' "$t/vm/kube.log" || die "ci/kube.sh's skip is not a failure: $(cat "$t/vm/kube.log")"
    ok "--vm: rollout has the checkout's kith built in its target folder; kube goes by ci/kube.sh --vm, whose skip fails too"
    # the local fallback: no KITH_REMOTE, or a cluster that does not answer, runs cargo test with the same args and exit
    cat >"$t/bin/cargo" <<'EOF'
#!/bin/sh
echo "$@" >"$FAKE_RAN"
exit 7
EOF
    fallback() {
        expected=$1
        shift
        : >"$t/ran"
        code=0
        # shellcheck disable=SC2031 # (the PATH of the subshell above is not wanted here)
        $env PATH="$t/bin:$PATH" FAKE_RAN="$t/ran" sh "$self" "$@" 2>/dev/null || code=$?
        if [ -z "$expected" ]; then
            [ "$code" = 64 ] && [ ! -s "$t/ran" ] || die "unknown commit fell through to cargo ($env)"
        else
            [ "$code" = 7 ] || die "no fallback ($env): exit $code"
            grep -Fqx "test $expected" "$t/ran" || die "expected cargo test $expected ($env)"
        fi
    }
    for env in "env -u KITH_REMOTE" "env KITH_REMOTE=127.0.0.1:1 KITH_REMOTE_CREDS=$t"; do
        fallback "-p kithd -q" HEAD -p kithd -q
        fallback "-p kithd --bin kithd netboot" -p kithd --bin kithd netboot
        fallback "netboot" --fan HEAD netboot
        fallback "" missing/commit/for/this/test
    done
    ok "with no cluster, cargo test runs here with the same args and exit status"
    echo "self-test passed"
}
