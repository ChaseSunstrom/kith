# shellcheck shell=sh
# shellcheck disable=SC2034,SC2046,SC2086,SC2154 # (names the driver and its parts share; lists of words)
# Sourced by machines.sh for --test disk (which ci/vm/tests.sh sets up): it runs inside the
# driver's shell, with its variables and functions (machines.sh's: stick, blank, drive, lan, vm,
# hears, installed, fail); not a script to run alone.
#
# The second disk, as docs/adr-second-disk.md has it, through the verbs: one node made by the
# installer with its state encrypted (a data disk's key is kept in that state), a cluster of it
# claimed, and then, over TLS as the claimed Identity (what `kith node disk add`, `list` and
# `remove` send): a disk with a GPT on it is refused and left as it was, a disk file of 16 GiB
# (sparse) is added, mounted (its file system grown to the disk), listed, and mounted again at the
# next start from its header and the key in the state; removed, its header is zero and it is
# listed as nobody's. Another disk file, never named, is byte for byte what it was at the end.
# Every disk here is a file in this test's own directory, and the node is only a VM.
# Then (T-1316, on the same node): an add and a remove asked while a 2 GiB add holds the disk verb's
# turn are refused as busy, and the add finishes; a remove cut at a random moment ends with the disk
# nobody's and its header zero, whichever side of the erase's rename the cut fell on; a 64 MiB disk
# with old plaintext on it is refused without --wipe, and added with it overwritten: the plaintext is
# gone, and every MiB after the header is noise (ADR section 2: the add overwrites the whole disk).
[ "$time" -gt 1800 ] || time=1800
known=kithknown0001 signed=kithsigned0001 unknown=kithother0001
big=kithbig0001 small=kithsmall0001

# (Sparse: 16 GiB of a file that holds what is written. The unknown disk has bytes in it that
# are not zeros, at its start and its end; the signed one has the mark of a GPT at byte 512.)
truncate -s 16G "$work/known.raw"
truncate -s 256M "$work/other.raw"
dd if=/dev/urandom of="$work/other.raw" bs=1M count=4 conv=notrunc status=none
dd if=/dev/urandom of="$work/other.raw" bs=1M count=4 seek=252 conv=notrunc status=none
truncate -s 64M "$work/signed.raw"
printf 'EFI PART' | dd of="$work/signed.raw" bs=1 seek=512 conv=notrunc status=none
# (Zeros, 2 GiB sparse: added without --quick, so it is overwritten through its mapping.)
# The disk with old data must fit the 64 MiB seed file system after the disk header.
truncate -s 2G "$work/big.raw"
yes 'KITH-OLD-PLAINTEXT: the old data a wipe must take away' | head -c $((128 << 20)) >"$work/small.raw"
other_sum=$(sha256sum <"$work/other.raw")
signed_sum=$(sha256sum <"$work/signed.raw")
# (A serial is a property of the device, not of the drive: -device virtio-blk-pci.)
drives="-drive file=$work/known.raw,format=raw,if=none,id=known,discard=unmap -device virtio-blk-pci,drive=known,serial=$known"
drives="$drives -drive file=$work/signed.raw,format=raw,if=none,id=signed -device virtio-blk-pci,drive=signed,serial=$signed"
drives="$drives -drive file=$work/other.raw,format=raw,if=none,id=other -device virtio-blk-pci,drive=other,serial=$unknown"
drives="$drives -drive file=$work/big.raw,format=raw,if=none,id=big -device virtio-blk-pci,drive=big,serial=$big"
drives="$drives -drive file=$work/small.raw,format=raw,if=none,id=small -device virtio-blk-pci,drive=small,serial=$small"

field() { python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]], end="")' "$1"; }
forget() { # PID...: ended and waited for, taken out of $vms (the EXIT trap signals what is left)
    kept=''
    for p in $vms; do
        case " $* " in *" $p "*) ;; *) kept="$kept $p" ;; esac
    done
    vms=$kept
}
# The cluster's admin, to n1: METHOD PATH [FILE with JSON to send]. The status is in $code and the
# answer in $work/answer, whatever it is (a refusal is an answer; nothing at all fails the call).
call() {
    code=$(curl -s -o "$work/answer" -w '%{http_code}' --max-time 900 --cacert "$work/ca.pem" --cert "$work/cert.pem" --key "$work/key.pem" \
        --resolve "kith:$((port + 1)):127.0.0.1" -X "$1" ${3:+-H 'Content-Type: application/json' --data-binary "@$3"} \
        "https://kith:$((port + 1))$2")
}
# The disks listed (GET) and what is said of the one with serial $1: "known|unknown STATE [ID]".
listed() {
    call GET /v1/disks/n1 || fail "the disks could not be listed: no answer"
    [ "$code" = 200 ] || fail "the disks could not be listed ($code: $(cat "$work/answer"))"
}
of() {
    python3 -c '
import json, sys
found = json.load(open(sys.argv[1]))
for group in ("known", "unknown"):
    for d in found[group]:
        if "serial " + sys.argv[2] + ")" in d.get("disk", ""):
            print(group, d["state"], d.get("id", ""))
' "$work/answer" "$1"
}
# Node n1 from its disk, on the network the nodes share, with the disk files $drives (no TPM:
# its state is encrypted, and its key is on its disk beside the lock until another node holds it).
node() { # LOG
    monitor=unix:$work/$1.mon,server=on,wait=off
    vm "$1" -m 1024 $(drive n1.disk) $(lan 1) $drives
    monitor=
    n1=$vm
}
# The node asked to restart from its keyboard, as the machine's own tests do: it stops its
# services, closes what it opened, and the VM ends (-no-reboot).
stop_node() { # LOG
    echo sendkey ctrl-alt-delete | socat - "unix-connect:$work/$1.mon" >/dev/null
    wait "$n1" || fail "$1 did not end within ${time} s of being told to restart"
    forget "$n1"
    machine_said "$work/$1.log" 'reboot: Restarting system' || fail "kithd did not restart the machine ($1) when told"
    ! grep -aqE 'Kernel panic|EXT4-fs error|panicked at' "$work/$1.log" || fail "$1 panicked, or its file system was found broken"
    ! said_in "$work/$1.log" 'kithd: the data disk .* is not closed' || fail "a data disk was not closed when $1 restarted"
}

# As call, for a verb run in the background: the answer in OUT and its status in OUT.code.
answer_to() { # OUT METHOD PATH [FILE with JSON to send]
    curl -s -o "$1" -w '%{http_code}' --max-time 900 --cacert "$work/ca.pem" --cert "$work/cert.pem" --key "$work/key.pem" \
        --resolve "kith:$((port + 1)):127.0.0.1" -X "$2" ${4:+-H 'Content-Type: application/json' --data-binary "@$4"} \
        "https://kith:$((port + 1))$3" >"$1.code"
}
# FILE FROM: every MiB of FILE from byte FROM (a whole MiB) compresses to no less than 99% of its size, so
# none of it is a usage map, a zero region or a repeat (ADR section 3, item 3).
entropy_ok() {
    size=$(stat -c %s "$1") at=$2
    while [ $((at + (1 << 20))) -le "$size" ]; do
        packed=$(dd if="$1" bs=1M skip=$((at >> 20)) count=1 status=none | gzip -c | wc -c)
        [ $((packed * 100)) -ge $((99 * (1 << 20))) ] || return 1
        at=$((at + (1 << 20)))
    done
}

# The installer, on a blank disk, with the state encrypted; and no data disk yet, so none to choose.
printf 'disk: only\nhostname: n1\nip: 10.9.0.1/24\nencrypt: true\n' >"$work/n1.yaml"
stick n1 "$work/n1.yaml"
blank n1
vm install-n1 -m 1024 $(drive n1.stick) $(drive n1.disk)
installed install-n1 vdb
machine_said "$work/install-n1.log" 'shown this once:' || fail "the installer showed no recovery key for n1"

# The node, with the three disk files beside its own; its cluster claimed by the token it prints.
node n1
hears n1 'sends this token to /v1/claim does: kith1.'
token=$(console_lines "$work/n1.log" | grep -ao 'sends this token to /v1/claim does: kith1\.[0-9a-f.]*')
end=$(($(date +%s) + time))
until claimed=$(curl -sfk --max-time 10 -H 'Content-Type: application/json' -d "{\"token\":\"${token##* }\",\"name\":\"root\"}" "https://127.0.0.1:$((port + 1))/v1/claim"); do
    [ "$(date +%s)" -lt "$end" ] || fail "n1's cluster could not be claimed"
    sleep 0.2
done
for part in ca cert key; do
    printf '%s' "$claimed" | (umask 077 && field "$part" >"$work/$part.pem") || fail "the claim was refused: $claimed"
done
hears n1 'kithd: data disks: known: none; unknown: '
said_line=$(console_lines "$work/n1.log" | grep -ao 'kithd: data disks: .*' | tail -n 1)
for serial in $known $signed $unknown; do
    case $said_line in *"serial $serial"*) ;; *) fail "the start did not list the disk file with serial $serial: $said_line" ;; esac
done
case $said_line in *mounted*) fail "a disk nobody added was mounted at the start: $said_line" ;; esac

# Listed, then asked for what is wrong: a disk with a GPT (refused, left as it was, and the answer
# says what it holds and the way past it), a serial no disk has, and another node's name.
listed
[ "$(of "$known")" = "unknown not ours " ] || fail "the disk file to be added is not listed as nobody's: $(of "$known")"
[ "$(of "$signed")" = "unknown not ours " ] || fail "the disk file with a GPT is not listed as nobody's: $(of "$signed")"
printf '{"serial":"%s","quick":true}' "$signed" >"$work/add-signed.json"
call POST /v1/disks/n1 "$work/add-signed.json" || fail "no answer to adding the disk with a GPT"
[ "$code" = 409 ] || fail "the disk with a GPT was not refused ($code: $(cat "$work/answer"))"
grep -aqF 'a GPT' "$work/answer" || fail "the refusal does not say what the disk holds: $(cat "$work/answer")"
grep -aqF -- '--wipe' "$work/answer" || fail "the refusal does not say how to go past it: $(cat "$work/answer")"
[ "$(sha256sum <"$work/signed.raw")" = "$signed_sum" ] || fail "the refused disk was written to"
printf '{"serial":"nobody","quick":true}' >"$work/add-nobody.json"
call POST /v1/disks/n1 "$work/add-nobody.json" || fail "no answer to adding a disk no one has"
[ "$code" = 409 ] || fail "a serial no disk has was not refused ($code: $(cat "$work/answer"))"
call POST /v1/disks/n2 "$work/add-nobody.json" || fail "no answer to adding to another node"
[ "$code" = 409 ] || fail "a node that is not this one was not refused ($code: $(cat "$work/answer"))"
[ "$(sha256sum <"$work/other.raw")" = "$other_sum" ] || fail "the disk nobody named was written to"

# The add: the file's 16 GiB are the disk's, its header is on it, it is mounted, and it holds
# what it was given (sparse still: the quick add writes the header and the file system's start).
printf '{"serial":"%s","quick":true}' "$known" >"$work/add-known.json"
call POST /v1/disks/n1 "$work/add-known.json" || fail "no answer to adding the disk"
[ "$code" = 200 ] || fail "the disk was not added ($code: $(cat "$work/answer"))"
id=$(field id <"$work/answer")
[ "${#id}" = 32 ] || fail "the add gave no id: $(cat "$work/answer")"
grep -aqE '"mounted": *true' "$work/answer" || fail "the disk added was not mounted: $(cat "$work/answer")"
[ "$(head -c 12 "$work/known.raw")" = 'kith-disk v1' ] || fail "the disk has no kith-disk header after the add"
[ "$(stat -c %s "$work/known.raw")" = $((16 << 30)) ] || fail "the disk file is not 16 GiB any more"
[ $(($(stat -c %b "$work/known.raw") * 512)) -lt $((2 << 30)) ] || fail "the quick add wrote over 2 GiB of a 16 GiB disk"
listed
[ "$(of "$known")" = "known mounted $id" ] || fail "the added disk is not listed as mounted: $(of "$known")"
call POST /v1/disks/n1 "$work/add-known.json" || fail "no answer to adding the disk twice"
[ "$code" = 409 ] || fail "the disk was added a second time ($code: $(cat "$work/answer"))"
grep -aqF 'already added' "$work/answer" || fail "a disk added again is not told it is added already (it is mapped, and not \"held by something else\"): $(cat "$work/answer")"
# Each verb left its entry in the audit log (who, what, and whether it was done), the add one when
# it began as well, and the add sent to another node's name its refusal.
call GET '/v1/audit?tail=100' || fail "the audit log could not be read"
[ "$code" = 200 ] || fail "the audit log could not be read ($code)"
grep -aqF 'disk add --quick started' "$work/answer" || fail "the add left no entry in the audit log when it began: $(cat "$work/answer")"
grep -aqF 'disk add --quick"' "$work/answer" || fail "the add left no entry in the audit log: $(cat "$work/answer")"
grep -aqF "Disk/$id" "$work/answer" || fail "the audit log does not name the disk added"
grep -aqF 'Node/n2' "$work/answer" || fail "the add sent to another node left no entry in the audit log"

# Restarted: nobody asks again; the scan at start finds the header and the key and mounts it.
stop_node n1
node n1b
hears n1b 'kithd: init: state on /dev/dm-'
hears n1b 'kithd: data disks: '
said_line=$(console_lines "$work/n1b.log" | grep -ao 'kithd: data disks: .*' | tail -n 1)
case $said_line in *"serial $known"*mounted*) ;; *) fail "the added disk was not mounted at the next start: $said_line" ;; esac
case $said_line in *"serial $unknown"*"left alone"*) ;; *) fail "the disk nobody added is not left alone at the next start: $said_line" ;; esac
end=$(($(date +%s) + time))
until call GET /v1/disks/n1 && [ "$code" = 200 ]; do
    [ "$(date +%s)" -lt "$end" ] || fail "n1 did not answer after the restart"
    sleep 1
done
[ "$(of "$known")" = "known mounted $id" ] || fail "the disk is not listed as mounted after the restart: $(of "$known")"

# A verb meanwhile: the 2 GiB add is overwritten through its mapping, which takes a while, and holds the one
# turn all the while. Once its entry shows in the audit log, an add and a remove asked during it are refused
# as busy, and the add finishes, mounted.
printf '{"serial":"%s","quick":false}' "$big" >"$work/add-big.json"
answer_to "$work/big.out" POST /v1/disks/n1 "$work/add-big.json" &
bigpid=$!
tries=0
until call GET '/v1/audit?tail=100' && grep -aqF 'disk add started' "$work/answer"; do
    tries=$((tries + 1))
    [ "$tries" -lt 120 ] || fail "the add of the 2 GiB disk never began: $(cat "$work/answer")"
    sleep 0.5
done
call POST /v1/disks/n1 "$work/add-known.json" || fail "no answer to an add asked during another verb"
[ "$code" = 409 ] || fail "an add asked while a disk verb runs was not refused ($code: $(cat "$work/answer"))"
grep -aqF 'another disk verb is running' "$work/answer" || fail "the refusal of an add during a verb does not say so: $(cat "$work/answer")"
call DELETE "/v1/disks/n1/$id" || fail "no answer to a remove asked during another verb"
[ "$code" = 409 ] || fail "a remove asked while a disk verb runs was not refused ($code: $(cat "$work/answer"))"
grep -aqF 'another disk verb is running' "$work/answer" || fail "the refusal of a remove during a verb does not say so: $(cat "$work/answer")"
wait "$bigpid" || true
[ "$(cat "$work/big.out.code")" = 200 ] || fail "the 2 GiB add did not finish ($(cat "$work/big.out.code"): $(cat "$work/big.out"))"
grep -aqE '"mounted": *true' "$work/big.out" || fail "the 2 GiB disk was not mounted when added: $(cat "$work/big.out")"
big_id=$(field id <"$work/big.out")
[ "${#big_id}" = 32 ] || fail "the 2 GiB add gave no id: $(cat "$work/big.out")"
[ "$(stat -c %s "$work/big.raw")" = $((2 << 30)) ] || fail "the 2 GiB disk file changed its size"
echo "vm.sh: ok: an add and a remove asked while a 2 GiB add held the disk verb's turn were refused as busy, and the add finished mounted"

# The remove: unmounted, its mapping gone, its header zero, its key forgotten; nobody's again.
call DELETE "/v1/disks/n1/$id" || fail "no answer to removing the disk"
[ "$code" = 200 ] || fail "the disk was not removed ($code: $(cat "$work/answer"))"
cmp -s -n 4096 "$work/known.raw" /dev/zero || fail "the removed disk's header is not zero"
listed
[ "$(of "$known")" = "unknown not ours " ] || fail "the removed disk is not listed as nobody's: $(of "$known")"
call DELETE "/v1/disks/n1/$id" || fail "no answer to removing the disk twice"
[ "$code" = 409 ] || fail "a disk removed was removed a second time ($code: $(cat "$work/answer"))"
call GET '/v1/audit?tail=100' || fail "the audit log could not be read"
grep -aqF 'disk remove' "$work/answer" || fail "the remove left no entry in the audit log"
grep -aqF "Serial/$known" "$work/answer" || fail "the remove's entry in the audit log does not name the disk's serial"

# A remove cut at a moment the test does not pick: the node is killed (a power cut) as the remove of the 2 GiB
# disk starts. Started again, the disk is either still mounted (the cut came before its entry was renamed, so the
# remove is asked again) or nobody's, its header zero: a cut after the rename is finished by the boot.
answer_to "$work/rmbig.out" DELETE "/v1/disks/n1/$big_id" &
rmpid=$!
kill "$n1"
wait "$n1" 2>/dev/null || true
forget "$n1"
wait "$rmpid" 2>/dev/null || true
node n1x
hears n1x 'kithd: init: state on /dev/dm-'
end=$(($(date +%s) + time))
until call GET /v1/disks/n1 && [ "$code" = 200 ]; do
    [ "$(date +%s)" -lt "$end" ] || fail "n1 did not answer after the cut"
    sleep 1
done
case $(of "$big") in
    "known "*)
        call DELETE "/v1/disks/n1/$big_id" || fail "no answer to removing the 2 GiB disk after the cut"
        [ "$code" = 200 ] || fail "the 2 GiB disk was not removed after the cut ($code: $(cat "$work/answer"))"
        # DELETE returned its own result. Read the disk list again before checking its state.
        listed
        ;;
esac
[ "$(of "$big")" = "unknown not ours " ] || fail "the 2 GiB disk is not nobody's after a cut remove: $(of "$big")"
cmp -s -n 4096 "$work/big.raw" /dev/zero || fail "the 2 GiB disk's header is not zero after a cut remove"
echo "vm.sh: ok: a remove of a 2 GiB disk cut by a power cut ended with the disk nobody's and its header zero, whichever side of the erase's rename the cut fell on"

# A disk with old data on it: refused without --wipe, which the answer says; with --wipe it is added overwritten.
# Its header is on it, the old plaintext is not in the file, and every MiB after the header is noise.
printf '{"serial":"%s","quick":false}' "$small" >"$work/add-small.json"
call POST /v1/disks/n1 "$work/add-small.json" || fail "no answer to adding a disk with data on it"
[ "$code" = 409 ] || fail "a disk with data on it was added without --wipe ($code: $(cat "$work/answer"))"
if grep -aqF 'not zero' "$work/answer" && grep -aqF -- '--wipe' "$work/answer"; then :; else fail "the refusal does not say the disk has data and how to go past it: $(cat "$work/answer")"; fi
[ "$(grep -caF 'KITH-OLD-PLAINTEXT' "$work/small.raw")" -gt 0 ] || fail "the disk refused was written to"
printf '{"serial":"%s","wipe":true,"quick":false}' "$small" >"$work/add-small-wipe.json"
call POST /v1/disks/n1 "$work/add-small-wipe.json" || fail "no answer to adding the disk with --wipe"
[ "$code" = 200 ] || fail "the disk with data on it was not added with --wipe ($code: $(cat "$work/answer"))"
grep -aqE '"mounted": *true' "$work/answer" || fail "the wiped disk was not mounted: $(cat "$work/answer")"
small_id=$(field id <"$work/answer")
[ "$(head -c 12 "$work/small.raw")" = 'kith-disk v1' ] || fail "the wiped disk has no kith-disk header after the add"
call DELETE "/v1/disks/n1/$small_id" || fail "no answer to removing the wiped disk"
[ "$code" = 200 ] || fail "the wiped disk was not removed ($code: $(cat "$work/answer"))"
stop_node n1x
! grep -aqF 'KITH-OLD-PLAINTEXT' "$work/small.raw" || fail "the old plaintext is still in the disk file after the wipe"
entropy_ok "$work/small.raw" $((1 << 20)) || fail "a MiB of the wiped disk after its header is not noise (a usage map, a zero or a repeat)"
echo "vm.sh: ok: a disk with old data refused without --wipe, which says so; with --wipe, added overwritten: the old plaintext is gone from the disk file and every MiB after its header is noise"
node n1c
hears n1c 'kithd: data disks: known: none; unknown: '
stop_node n1c
[ "$(sha256sum <"$work/other.raw")" = "$other_sum" ] || fail "the disk nobody named was written to"
[ "$(sha256sum <"$work/signed.raw")" = "$signed_sum" ] || fail "the disk with a GPT was written to"
echo "vm.sh: ok: a node with its state encrypted: a disk file with a GPT refused and left alone, one of 16 GiB (sparse) added by the verb, mounted, listed and audited, mounted again at the next start from its header and key, removed with its header zero and nobody's again, and the disk file nobody named kept byte for byte"
exit 0
