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
# And the rest of the ADR's section 3, on the same node: the serial of the disk it runs from is refused;
# an add killed between `pending` and the header, and one killed between the header and `ready`, are each
# finished by a second add with no --wipe; a file written on a data disk is read again after a start that
# opened the state by the key on its disk, by the recovery key typed and by the passphrase typed; a duress
# code typed leaves the data disk as it was, with nothing left that opens it. And a machine of its own in no
# cluster, asked on its own socket: an add is refused while its state is in the clear, and with the state
# encrypted a disk is added, listed and removed.
[ "$time" -gt 1800 ] || time=1800
known=kithknown0001 signed=kithsigned0001 unknown=kithother0001
big=kithbig0001 small=kithsmall0001
root_disk=kithroot0001 stays=kithstays0001 cut=kithcut0001 late=kithlate0001 stray=kithstray0001 lone=kithlone0001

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
# (stays: a data disk through every start below. cut and late: an add of each is killed. stray: given the
# header of late, which is not its own. lone: the disk of the machine in no cluster.)
truncate -s 128M "$work/stays.raw" "$work/lone.raw"
truncate -s 256M "$work/cut.raw" "$work/late.raw"
truncate -s 64M "$work/stray.raw"
# Only what this test made is ever a machine's disk: a regular file, never a device or a link to one.
only_files() { for one in "$@"; do [ -f "$one" ] && [ ! -L "$one" ] || return 1; done; }
! only_files /dev/null || fail "a device node passes for a disk file"
only_files "$work/known.raw" "$work/signed.raw" "$work/other.raw" "$work/big.raw" "$work/small.raw" "$work/stays.raw" \
    "$work/cut.raw" "$work/late.raw" "$work/stray.raw" "$work/lone.raw" || fail "a disk of this test is not a regular file"
other_sum=$(sha256sum <"$work/other.raw")
signed_sum=$(sha256sum <"$work/signed.raw")
# (A serial is a property of the device, not of the drive: -device virtio-blk-pci.)
drives="-drive file=$work/known.raw,format=raw,if=none,id=known,discard=unmap -device virtio-blk-pci,drive=known,serial=$known"
drives="$drives -drive file=$work/signed.raw,format=raw,if=none,id=signed -device virtio-blk-pci,drive=signed,serial=$signed"
drives="$drives -drive file=$work/other.raw,format=raw,if=none,id=other -device virtio-blk-pci,drive=other,serial=$unknown"
drives="$drives -drive file=$work/big.raw,format=raw,if=none,id=big -device virtio-blk-pci,drive=big,serial=$big"
drives="$drives -drive file=$work/small.raw,format=raw,if=none,id=small -device virtio-blk-pci,drive=small,serial=$small"
for name in stays cut late stray; do
    eval "serial=\$$name"
    drives="$drives -drive file=$work/$name.raw,format=raw,if=none,id=$name,discard=unmap -device virtio-blk-pci,drive=$name,serial=$serial"
done
# (The node's own disk, with a serial too: the add must refuse it. The installer finds it by that serial.)
own_disk="-drive file=$work/n1.disk,format=raw,if=none,id=root -device virtio-blk-pci,drive=root,serial=$root_disk"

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
    vm "$1" -m 1024 $own_disk,bootindex=0 $(lan 1) $drives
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

# hears, for what comes within minutes or not at all.
soon() {
    long=$time time=300
    hears "$@"
    time=$long
}
hmp() { echo "$2" | socat - "unix-connect:$work/$1.mon" >/dev/null; } # LOG COMMAND: said to that machine's QEMU
types() { printf '%s\n' "$2" | socat - "unix-connect:$work/$1.tty" >/dev/null; } # LOG LINE: typed at its console
power_cut() { # n1 is gone at once; what it had given its disks is in their files
    kill "$n1"
    wait "$n1" 2>/dev/null || true
    forget "$n1"
}
# The scan of the disks at start LOG is over, and n1 answers; its disks are listed in $work/answer.
serves() { # LOG
    soon "$1" 'kithd: data disks: '
    end=$(($(date +%s) + 300))
    until call GET /v1/disks/n1 && [ "$code" = 200 ]; do
        [ "$(date +%s)" -lt "$end" ] || fail "n1 did not answer after the start $1"
        sleep 1
    done
}
add() { # SERIAL WIPE QUICK: asked of n1; the answer is in $code and $work/answer
    printf '{"serial":"%s","wipe":%s,"quick":%s}' "$1" "$2" "$3" >"$work/add.json"
    call POST /v1/disks/n1 "$work/add.json" || fail "no answer to adding the disk $1"
}
# JOB WANT ARGUMENT...: ci/pod.rs run on n1 itself with these arguments, by a Job; what it said is in
# $work/said.JOB once it has said WANT.
on_n1() {
    job=$1 want=$2
    shift 2
    printf '[{"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"%s"},"spec":{"retries":0,"template":{"exec":[{"name":"pod","command":["/var/lib/kith/volumes/default/tools/bin/pod"%s]}]}}}]' \
        "$job" "$(printf ',"%s"' "$@")" >"$work/job.json"
    call POST /v1/apply "$work/job.json" || fail "no answer to the Job $job"
    [ "$code" = 200 ] || fail "the Job $job was not applied ($code: $(cat "$work/answer"))"
    tries=0
    until call GET "/v1/logs/Job/default/$job" && grep -aqF "$want" "$work/answer"; do
        tries=$((tries + 1))
        [ "$tries" -lt 300 ] || fail "the Job $job never said $want: $(cat "$work/answer")"
        sleep 0.2
    done
    cp "$work/answer" "$work/said.$job"
}
# The first 16 MiB of a disk file's mapping are written: its add is past `pending` and its key, in the
# overwrite (which goes from the start to the end), and its header is still to come.
overwriting() { # NAME
    tries=0
    while cmp -s -n 4096 -i $((16 << 20)):0 "$work/$1.raw" /dev/zero; do
        tries=$((tries + 1))
        [ "$tries" -lt 1200 ] || fail "the overwrite of $1 never came to its 16th MiB"
        sleep 0.05
    done
    cmp -s -n 4096 "$work/$1.raw" /dev/zero || fail "$1 has a header while it is overwritten"
}
# The lock record on n1's disk, as anyone with the disk reads it: `none`, or the names of its lines.
# With `held` it is first written as n1 writes it once another node holds its key: without the `key:` line.
record() { # [held]
    python3 -I - "$work/n1.disk" "${1:-}" <<'PYTHON'
import hashlib
import struct
import sys

disk, at = open(sys.argv[1], "r+b"), {}
disk.seek(512 + 72)
entries = struct.unpack("<Q", disk.read(8))[0] * 512
for index in range(128):
    disk.seek(entries + index * 128)
    entry = disk.read(128)
    first, last = struct.unpack("<QQ", entry[32:48])
    at[entry[56:].decode("utf-16-le").rstrip("\0")] = first * 512, (last + 1 - first) * 512
start, length = at["config"]
place = start + (512 << 10)
disk.seek(place)
rooms = [disk.read(4096).split(b"\0")[0].decode() for _ in range(2)]
if not rooms[0].startswith("kith-lock v1\n"):
    # (Not in the copy either, nor anywhere else of that partition.)
    disk.seek(start)
    left = disk.read(length)
    print("a way in is left" if b"\nrecovery: " in left or b"\nsecret: " in left else "none")
    sys.exit()
first, _, *lines = rooms[0].splitlines()
if sys.argv[2] == "held":
    lines = [line for line in lines if not line.startswith("key: ")]
    rest = "".join(line + "\n" for line in lines)
    room = f"{first}\nsum: {hashlib.sha256(rest.encode()).hexdigest()}\n{rest}".encode()
    disk.seek(place)
    disk.write(room.ljust(4096, b"\0") * 2)
print(*(line.split(":")[0] for line in lines))
PYTHON
}

# A machine in no cluster: the image as it is built, whose kithd is told no address to listen on, so nothing
# asks it but what runs on it. A Workload in its state asks the API on its socket (ci/pod.rs, `local`) for:
# the disks, an add of lone, the disks, a remove of the id the add gave, the disks. It has no card and runs
# beside the installer and n1's first start, so it takes no time of its own. First with its state in the clear.
for tool in mkfs.ext4 rustc od; do
    command -v "$tool" >/dev/null 2>&1 || skip "no $tool for the machine in no cluster"
done
rustc --edition 2024 -O -C panic=abort -C strip=symbols --target x86_64-unknown-linux-musl -o "$work/pod" "$root/ci/pod.rs" >&2
mkdir -p "$work/seed/tools"
cp "$work/pod" "$work/seed/tools/pod"
python3 -I -c '
import json, sys
disks = "/v1/disks/lone"
asks = ["GET", disks, "", "POST", disks, json.dumps({"serial": sys.argv[1], "quick": True}), "GET", disks, "", "DELETE", disks + "/ID", "", "GET", disks, ""]
unit = {"name": "ask", "command": ["/var/lib/kith/tools/pod", "local", "/run/kith/kithd.sock", *asks]}
print(json.dumps({"apiVersion": "kith.dev/v1", "kind": "Workload", "metadata": {"name": "ask"}, "spec": {"replicas": 1, "template": {"exec": [unit]}}}))
' "$lone" >"$work/ask.json"
# (A store file, as a kithd from before replication left one: the node brings it in at its start.)
KITH_STORE="$work/seed/store.json" "$(sh "$root/ci/musl.sh")/kith" apply --file "$work/ask.json" >&2 || fail "the lone machine's store was not made"
rm -f "$work/seed/store.json.lock"
cp "$osdir/kith-os.raw" "$work/lone.disk"
sfdisk -l -o Start,Sectors,Name "$work/lone.disk" | awk '$3 == "state" { print $1, $2 }' >"$work/state.at"
read -r state_at state_sectors <"$work/state.at"
config_at=$(sfdisk -l -o Start,Name "$work/lone.disk" | awk '$2 == "config" { print $1 }')
[ -n "$state_at" ] || fail "no state partition in the image's table"
[ -n "$config_at" ] || fail "no config partition in the image's table"
mkfs.ext4 -q -d "$work/seed" -E root_owner=0:0 "$work/state.img" "$((state_sectors / 2))k" >&2
lone() { # LOG: the machine started from its image, its state new
    dd if="$work/state.img" of="$work/lone.disk" bs=512 seek="$state_at" conv=notrunc status=none
    vm "$1" $(drive lone.disk) -nic none \
        -drive "file=$work/lone.raw,format=raw,if=none,id=lone,discard=unmap" -device "virtio-blk-pci,drive=lone,serial=$lone"
    alone=$vm
}
answered() { console_lines "$work/$1.log" | grep -ao "local $2: .*" | tail -n 1; } # LOG N: its Nth answer
lone lone-clear

# The installer, on a blank disk, with the state encrypted; and no data disk yet, so none to choose.
# (Named by its serial: the serial the add refuses below is one the kernel shows of that disk.)
printf 'disk: "serial:%s"\nhostname: n1\nip: 10.9.0.1/24\nencrypt: true\n' "$root_disk" >"$work/n1.yaml"
stick n1 "$work/n1.yaml"
blank n1
only_files "$work/n1.disk" "$work/lone.disk" || fail "a machine's own disk is not a regular file"
# (The stick is a device of its own too: QEMU puts those before the ones a plain -drive makes, and it is the first.)
vm install-n1 -m 1024 -drive "file=$work/n1.stick,format=raw,if=none,id=stick" -device virtio-blk-pci,drive=stick,bootindex=0 $own_disk
installed install-n1 vdb
machine_said "$work/install-n1.log" 'shown this once:' || fail "the installer showed no recovery key for n1"
recovery=$(console_lines "$work/install-n1.log" | grep -ao 'shown this once: [0-9a-f-]*')
recovery=${recovery##* }

# The lone machine with its state in the clear: the add is refused and says why, nothing is known, and its
# disk is all zeros still. Then the same machine, disk and asks, with its state encrypted at its start (the
# lock record and the marker `kith node encrypt` leaves, as ci/vm/encrypt.sh writes them).
soon lone-clear 'local: all said'
kill "$alone"
wait "$alone" 2>/dev/null || true
forget "$alone"
case $(answered lone-clear 1) in "local 1: 200 "*"serial $lone)"*'"state":"not ours"'*) ;; *) fail "a machine in no cluster does not list its disk: $(answered lone-clear 1)" ;; esac
case $(answered lone-clear 2) in "local 2: 409 "*'state is not encrypted'*) ;; *) fail "an add on a node with its state in the clear was not refused for that: $(answered lone-clear 2)" ;; esac
case $(answered lone-clear 5) in "local 5: 200 "*'"known":[]'*) ;; *) fail "a disk is known on a node with its state in the clear: $(answered lone-clear 5)" ;; esac
cmp -s -n $((128 << 20)) "$work/lone.raw" /dev/zero || fail "the refused add wrote to the disk"
echo "vm.sh: ok: a node with its state in the clear refused to add a disk, said why, and left the disk as it was"
hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
printf 'kith-lock v1\nsecret: %s\nrecovery: %s\nkey: %s\n' "$(hex 32)" "$(hex 16)" "$(hex 64)" >"$work/lock"
printf 'kith-inplace pending v1\n' >"$work/marker"
truncate -s 4096 "$work/lock" "$work/marker"
for at in 1024 1032; do dd if="$work/lock" of="$work/lone.disk" bs=512 seek=$((config_at + at)) conv=notrunc status=none; done
dd if="$work/marker" of="$work/lone.disk" bs=512 seek=$((config_at + 128)) conv=notrunc status=none
lone lone-sealed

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

# The lone machine, its state encrypted: the same asks add the disk, list it mounted under its id, remove it,
# and list it as nobody's. (Its header is zero again; what the add wrote after it is there.)
soon lone-sealed 'local: all said'
kill "$alone"
wait "$alone" 2>/dev/null || true
forget "$alone"
machine_said "$work/lone-sealed.log" 'kithd: init: the state is encrypted in place' || fail "the lone machine's state was not encrypted"
lone_id=$(answered lone-sealed 2 | grep -o '"id":"[0-9a-f]*"' || true)
case $(answered lone-sealed 2) in "local 2: 200 "*'"mounted":true'*) ;; *) fail "a node in no cluster did not add a disk: $(answered lone-sealed 2)" ;; esac
case $(answered lone-sealed 3) in "local 3: 200 "*"serial $lone)"*"$lone_id"*'"state":"mounted"'*) ;; *) fail "a node in no cluster does not list the disk it added: $(answered lone-sealed 3)" ;; esac
case $(answered lone-sealed 4) in "local 4: 200 "*"$lone_id"*'"removed":true'*) ;; *) fail "a node in no cluster did not remove its disk: $(answered lone-sealed 4)" ;; esac
case $(answered lone-sealed 5) in "local 5: 200 "*'"known":[]'*"serial $lone)"*'"state":"not ours"'*) ;; *) fail "a node in no cluster lists a removed disk as its own: $(answered lone-sealed 5)" ;; esac
[ "${#lone_id}" = 39 ] || fail "the add of a node in no cluster gave no id: $lone_id"
cmp -s -n 4096 "$work/lone.raw" /dev/zero || fail "the header of the lone machine's removed disk is not zero"
! cmp -s -n $((1 << 20)) "$work/lone.raw" /dev/zero || fail "nothing was ever written to the lone machine's disk"
echo "vm.sh: ok: a node in no cluster, its state encrypted, added, listed and removed a disk, asked on its own socket"

# ci/pod.rs on n1's own disk, by the files of a Volume, to look at the data disks from the node. First: the
# file system of the 16 GiB disk reaches its end, less what it keeps for itself (its inode tables, journal
# and room to grow: under 256 MiB). A seed with no room to grow would end at 8 GiB, n1's own disk at 2.
mkdir -p "$work/tools"
cp "$work/pod" "$work/tools/pod"
tar -C "$work/tools" --owner=0 --group=0 -cf "$work/tools.tar" pod
printf '[{"apiVersion":"kith.dev/v1","kind":"Volume","metadata":{"name":"tools"},"spec":{"node":"n1","path":"bin"}}]' >"$work/volume.json"
call POST /v1/apply "$work/volume.json" || fail "no answer to applying a Volume"
[ "$code" = 200 ] || fail "the Volume was not applied ($code: $(cat "$work/answer"))"
call PUT /v1/volumes/default/tools/files "$work/tools.tar" || fail "no answer to the files of a Volume"
[ "$code" = 200 ] || fail "the Volume took no files ($code: $(cat "$work/answer"))"
disks=/var/lib/kith/disks
on_n1 room 'disks: all said' disks $disks
room=$(grep -ao "disks: $id ready serial $known key 64 size [0-9]*" "$work/said.room" || true)
room=${room##* }
if [ "${room:-0}" -ge $((16384 - 256 << 20)) ] && [ "$room" -le $((16 << 30)) ]; then :; else fail "the file system of the 16 GiB disk is ${room:-not there} bytes long"; fi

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
small_sum=$(sha256sum <"$work/small.raw")
echo "vm.sh: ok: a disk with old data refused without --wipe, which says so; with --wipe, added overwritten: the old plaintext is gone from the disk file and every MiB after its header is noise"
node n1c
hears n1c 'kithd: data disks: known: none; unknown: '
serves n1c

# The disk the node runs from: its serial is one the kernel shows (the installer went by it), and an add of
# it is refused with --wipe too, names it among no disks seen, and leaves its table as it was.
table=$(head -c 1048576 "$work/n1.disk" | sha256sum)
add "$root_disk" true true
[ "$code" = 409 ] || fail "the disk the node runs from was not refused ($code: $(cat "$work/answer"))"
grep -aqF "$stays" "$work/answer" || fail "the refusal does not name the disks there are: $(cat "$work/answer")"
! grep -aqF "serial $root_disk)" "$work/answer" || fail "the disk the node runs from is offered: $(cat "$work/answer")"
[ "$(head -c 1048576 "$work/n1.disk" | sha256sum)" = "$table" ] || fail "the refused add wrote to the disk the node runs from"
echo "vm.sh: ok: the serial of the disk the node runs from is refused, with --wipe too, and its table is as it was"

# Two ways in more for its state (its recovery key was shown by the installer), and a duress code. A single
# node keeps the key of its state on its disk, so for now it opens with nothing typed.
passphrase='correct horse battery'
printf '{"passphrase":"%s"}' "$passphrase" >"$work/pass.json"
call POST /v1/lock/n1/passphrase "$work/pass.json" || fail "no answer to giving n1 a passphrase"
[ "$code" = 200 ] || fail "n1 was given no passphrase ($code: $(cat "$work/answer"))"
call POST '/v1/lock/n1?do=duress' || fail "no answer to asking for a duress code"
[ "$code" = 200 ] || fail "no duress code was made ($code)"
duress_code=$(field code <"$work/answer")
[ "${#duress_code}" = 39 ] || fail "what was made is no duress code"
tries=0
until call GET /v1/resources/NodeKey/n1 && grep -aq '"passphrase": *true' "$work/answer" && grep -aq '"duress": *true' "$work/answer"; do
    tries=$((tries + 1))
    [ "$tries" -lt 300 ] || fail "n1 did not take its passphrase and its duress code"
    sleep 0.2
done

# A data disk to be there at every start from here on, with a file on it.
add "$stays" false true
[ "$code" = 200 ] || fail "the disk to keep was not added ($code: $(cat "$work/answer"))"
stays_id=$(field id <"$work/answer")
mark=KITH-MARK-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
on_n1 write 'keep: ' keep "$disks/$stays_id/data/mark" "$mark"
grep -aqF 'mark is new' "$work/said.write" || fail "the file was not written on the data disk: $(cat "$work/said.write")"
reads() { # LOG: the data disk is mounted at this start, and has the file (the disks are listed again after)
    [ "$(of "$stays")" = "known mounted $stays_id" ] || fail "the data disk is not mounted at the start $1: $(of "$stays")"
    on_n1 "read-$1" 'keep: ' keep "$disks/$stays_id/data/mark" 'another text'
    grep -aqF "mark holds $mark" "$work/said.read-$1" || fail "the file is not on the data disk at the start $1: $(cat "$work/said.read-$1")"
    listed
}

# An add killed between `pending` and the header: the power goes in the overwrite (at 32 MiB a second).
hmp n1c 'block_set_io_throttle cut 0 0 33554432 0 0 0'
printf '{"serial":"%s"}' "$cut" >"$work/add-cut.json"
answer_to "$work/cut.out" POST /v1/disks/n1 "$work/add-cut.json" &
cutpid=$!
overwriting cut
power_cut
wait "$cutpid" 2>/dev/null || true
[ ! -s "$work/cut.out" ] || fail "the add was answered before it was cut: $(cat "$work/cut.out")"
cmp -s -n 4096 "$work/cut.raw" /dev/zero || fail "the disk of the add cut before its header has one"

# Started again, by the key on its disk: the data disk is mounted and has the file. The cut add left its entry
# `pending` and its key, and a disk that is nobody's; the same add, with no --wipe, takes that entry and ends.
node n1d
soon n1d "kithd: init: the key of this node's encrypted state is still on its disk"
serves n1d
reads n1d
[ "$(of "$cut")" = "unknown not ours " ] || fail "a disk whose add was cut before its header is not listed as nobody's: $(of "$cut")"
on_n1 pending 'disks: all said' disks $disks
cut_id=$(grep -ao "disks: [0-9a-f]* pending serial $cut key 64 " "$work/said.pending" | cut -d ' ' -f 2)
[ "${#cut_id}" = 32 ] || fail "the add cut before its header left no pending entry with a key: $(cat "$work/said.pending")"
add "$cut" false false
[ "$code" = 200 ] || fail "the add cut before its header was not finished by a second ($code: $(cat "$work/answer"))"
[ "$(field id <"$work/answer")" = "$cut_id" ] || fail "the second add did not take the entry of the cut one ($cut_id): $(cat "$work/answer")"
grep -aqE '"mounted": *true' "$work/answer" || fail "the disk of the second add was not mounted: $(cat "$work/answer")"
echo "vm.sh: ok: an add cut by a power cut between its pending entry and the header left the disk nobody's, and the same add again, with no --wipe, took its entry and finished"

# An add killed between the header and `ready`. That is one write of the state apart, so the state's disk is
# held: once the overwrite runs (the entry and the key are kept), QEMU takes a byte a second of what n1 writes
# to its own disk, and the data disk goes at full speed. The header comes, and `ready` cannot.
hmp n1d 'block_set_io_throttle late 0 0 33554432 0 0 0'
printf '{"serial":"%s"}' "$late" >"$work/add-late.json"
answer_to "$work/late.out" POST /v1/disks/n1 "$work/add-late.json" &
latepid=$!
overwriting late
hmp n1d 'block_set_io_throttle root 0 0 1 0 0 0'
hmp n1d 'block_set_io_throttle late 0 0 0 0 0 0'
tries=0
until [ "$(head -c 12 "$work/late.raw" | tr -d '\0')" = 'kith-disk v1' ]; do
    tries=$((tries + 1))
    [ "$tries" -lt 1200 ] || fail "the header of the held add never came"
    sleep 0.05
done
sleep 1
[ ! -s "$work/late.out" ] || fail "the add ended though its node could not write ready: $(cat "$work/late.out")"
power_cut
wait "$latepid" 2>/dev/null || true
late_id=$(head -c 4096 "$work/late.raw" | tr -d '\0' | sed -n 's/^id: //p')
[ "${#late_id}" = 32 ] || fail "the header of the cut add names no id: $late_id"
# (The same header on a disk that is not the one: an add of that one must not be resumed.)
dd if="$work/late.raw" of="$work/stray.raw" bs=4096 count=1 conv=notrunc status=none

# The key is taken off n1's disk, as n1 does once another node holds it: from here something must be typed.
for want in key recovery passphrase duress; do
    case " $(record) " in *" $want "*) ;; *) fail "n1's lock record has no $want: $(record)" ;; esac
done
case " $(record held) " in *' key '*) fail "the key is still in n1's lock record" ;; esac

# The recovery key, typed: the state is open, and the data disks with it, with nothing more said or typed. Not
# before, and not by a line that is no key.
waits() { # LOG: the machine waits for what opens its state, and has not opened it
    soon "$1" 'Or type its passphrase, or the recovery key'
    soon "$1" 'still locked'
    ! machine_said "$work/$1.log" 'state on' || fail "$1 opened its state with nothing typed"
}
node n1e
waits n1e
types n1e 'correct horse batterz'
soon n1e "kithd: init: that does not open this node's state"
! machine_said "$work/n1e.log" 'state on' || fail "n1 opened its state by a wrong passphrase"
types n1e "$recovery"
soon n1e 'kithd: init: opened with the recovery key'
serves n1e
reads n1e
[ "$(of "$cut")" = "known mounted $cut_id" ] || fail "the disk of the finished add is not mounted at the next start: $(of "$cut")"

# The add cut after its header: the entry is `pending`, the disk nobody's though it has the header. The other
# disk with that header is refused without --wipe; the disk itself is taken up, under the id it has.
[ "$(of "$late")" = "unknown not ours " ] || fail "a disk whose add was cut before ready is not listed as nobody's: $(of "$late")"
on_n1 headed 'disks: all said' disks $disks
grep -aqF "disks: $late_id pending serial $late key 64 " "$work/said.headed" || fail "the add cut after its header left no pending entry with a key: $(cat "$work/said.headed")"
add "$stray" false true
[ "$code" = 409 ] || fail "a disk with the header of another was added without --wipe ($code: $(cat "$work/answer"))"
grep -aqF 'a kith-disk header' "$work/answer" || fail "the refusal does not say the disk has a kith-disk header: $(cat "$work/answer")"
add "$late" false false
[ "$code" = 200 ] || fail "the add cut after its header was not resumed without --wipe ($code: $(cat "$work/answer"))"
[ "$(field id <"$work/answer")" = "$late_id" ] || fail "the resumed add has another id than the header ($late_id): $(cat "$work/answer")"
grep -aqE '"mounted": *true' "$work/answer" || fail "the disk of the resumed add was not mounted: $(cat "$work/answer")"
stop_node n1e
echo "vm.sh: ok: an add cut between the header and ready left the disk nobody's, and the same add again resumed it with no --wipe, under the id in its header; another disk with that header was refused"

# The passphrase, typed.
node n1f
waits n1f
types n1f "$passphrase"
soon n1f 'kithd: init: opened with its passphrase'
serves n1f
reads n1f
[ "$(of "$late")" = "known mounted $late_id" ] || fail "the disk of the resumed add is not mounted at the next start: $(of "$late")"
stop_node n1f
# (What was read on the node is not in the files: not the file's text, nor the file system's magic. Added with
# --quick, the disk shows which of its regions hold nothing, as its answer says: the entropy check fails.)
! grep -aqF "$mark" "$work/stays.raw" "$work/n1.disk" || fail "the text of a file on the data disk is on the disk in the clear"
[ "$(dd if="$work/stays.raw" bs=1 skip=$((4096 + 1080)) count=2 status=none | od -An -tx1 | tr -d ' \n')" != 53ef ] || fail "the data disk's file system can be read without its key"
! entropy_ok "$work/stays.raw" $((1 << 20)) || fail "a disk added with --quick shows no unused region: the entropy check cannot fail"
echo "vm.sh: ok: a data disk was mounted, and a file on it read, after its node opened its state by the key on its disk, by the recovery key typed and by the passphrase typed; the file is not on the disk in the clear"

# The duress code, typed: answered as a wrong line is. Then what opened this very state above opens nothing,
# and no data disk was looked at.
stays_sum=$(sha256sum <"$work/stays.raw")
[ "$(record)" != none ] || fail "n1 has no lock record before its duress code is typed"
node n1g
waits n1g
wrong=0
for line in "$duress_code" "$passphrase" "$recovery"; do
    types n1g "$line"
    wrong=$((wrong + 1)) tries=0
    until [ "$(said_count "$work/n1g.log" "kithd: init: that does not open this node's state")" -ge "$wrong" ]; do
        tries=$((tries + 1))
        [ "$tries" -lt 150 ] || fail "line $wrong typed at n1 after its duress code was not refused"
        sleep 0.2
    done
done
power_cut
if machine_said "$work/n1g.log" 'state on' || machine_said "$work/n1g.log" 'kithd: data disks: '; then fail "n1 opened its state or its disks after its duress code"; fi
[ "$(record)" = none ] || fail "n1's lock record is still on its disk after its duress code: $(record)"
# Started again, it finds the record erased and powers off. The data disk has its header and is byte for byte
# what it was: its key was in the state, whose own key was in the record alone.
node n1h
wait "$n1" || fail "n1 did not power off with its lock record erased"
forget "$n1"
machine_said "$work/n1h.log" "kithd: init: this node's lock record was erased" || fail "n1 does not say its lock record was erased"
if machine_said "$work/n1h.log" 'state on' || machine_said "$work/n1h.log" 'kithd: data disks: '; then fail "n1 opened its state or its disks with its lock record erased"; fi
[ "$(sha256sum <"$work/stays.raw")" = "$stays_sum" ] || fail "the data disk was written to by the duress or the start after it"
[ "$(head -c 12 "$work/stays.raw")" = 'kith-disk v1' ] || fail "the data disk has no header after the duress"
echo "vm.sh: ok: a duress code typed erased the lock record: the passphrase and the recovery key that had opened the state and its data disk open nothing, the next start powers off, and the data disk is as it was with no key to it"

[ "$(sha256sum <"$work/other.raw")" = "$other_sum" ] || fail "the disk nobody named was written to"
[ "$(sha256sum <"$work/signed.raw")" = "$signed_sum" ] || fail "the disk with a GPT was written to"
[ "$(sha256sum <"$work/small.raw")" = "$small_sum" ] || fail "a removed disk was written to at a later start"
cmp -s -n 4096 "$work/stray.raw" "$work/late.raw" || fail "the refused disk with another's header was written to"
cmp -s -n $(((64 << 20) - 4096)) -i 4096:0 "$work/stray.raw" /dev/zero || fail "the refused disk with another's header was written past it"
echo "vm.sh: ok: a node with its state encrypted: a disk file with a GPT refused and left alone, one of 16 GiB (sparse) added by the verb, mounted, listed and audited, mounted again at the next start from its header and key, removed with its header zero and nobody's again, and the disk file nobody named kept byte for byte"
exit 0
