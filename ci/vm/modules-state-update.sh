# shellcheck shell=sh
# shellcheck disable=SC2034,SC2154 # (names the driver and its parts share)
# Sourced by ci/vm.sh for --test modules-state-update (through tests.sh): it runs inside the
# driver's shell, with its variables and functions; not a script to run alone.
#
# The image of os/examples/modules-state-test.yaml keeps its driver as a module on the state
# partition, as os/modules-a.img and its tree (ci/vm/modules-state.sh). Here an update carries
# the module image of its own release (os/update.sh --modules): the node writes it under the
# other slot's name on state, after its free-space check and sha256 check, and only then the
# new kernel image. The running slot's image is never touched; a damaged module piece is
# refused; a release that cannot start falls back to the slot that runs, with its own image.
# (The free-space refusal is a unit test, crates/kithd/src/os.rs: a VM's state is too roomy to
# run out of room in a test of its own.)
    [ "$time" -gt 240 ] || time=240
    # (The one driver kept as a module, virtio-input, is wanted by a keyboard: as in modules-state.sh.)
    rng='-device virtio-keyboard-pci'
    # The release: the same spec at another version, so that its update carries the module image
    # its own kernel was built with.
    KITH_OS_VERSION=0.0.0-modules sh "$root/os/build.sh" --spec "$root/os/examples/modules-state-test.yaml" --out "$work/next" >&2
    [ -s "$work/next/kith-modules.img" ] && [ -s "$work/next/kith-modules.img.verity" ] || fail "the release's build has no module image to carry"
    cp "$work/next/kith-os.update" "$work/good.update"
    cp "$work/good.update" "$work/damaged.update"
    # (The last piece is the module tree's: its last bytes changed after the header named its hash.)
    printf 'kith-test-damage' | dd of="$work/damaged.update" bs=1 seek=$(($(stat -c %s "$work/good.update") - 16)) conv=notrunc status=none
    cp "$work/next/root.squashfs" "$work/broken.root"
    dd if=/dev/urandom of="$work/broken.root" bs=4096 count=8 conv=notrunc status=none
    sh "$root/os/update.sh" --modules "$work/next/kith-modules.img" "$work/next/kith-modules.img.verity" \
        0.0.0-broken "$(sha256sum "$work/broken.root" | cut -d ' ' -f 1)" "$work/broken.root" \
        "$work/next/root.verity" "$work/next/kith-a.efi" "$work/next/kith-b.efi" >"$work/broken.update"
    # (A disk is whole sectors; kithd reads as much as the header says.)
    truncate -s %1M "$work/good.update" "$work/damaged.update" "$work/broken.update"
    given() { boot $rng -drive "file=$work/$1.update,format=raw,if=virtio,readonly=on"; }
    slot() { [ "$(grep -ac "Kernel command line:.*kith.slot=$1" "$work/log")" = "$2" ] || fail "expected $2 start(s) of slot $1"; }

    # The state's module files, read from the disk after a VM has ended (debugfs, as
    # modules-state.sh reads them): $1 is the slot, the files go to $work/$1.img and .verity.
    off() { sfdisk -l -o Start,Name "$work/disk.raw" | awk -v n="$1" '$2 == n { print $1 * 512 }'; }
    stateoff=$(off state)
    [ -n "$stateoff" ] || fail "no state partition in the image's table"
    fs() { debugfs -R "$1" "$work/disk.raw?offset=$stateoff" >"$work/fs.out" 2>&1; }
    keep() {
        rm -f "$work/$1.img" "$work/$1.verity"
        fs "dump /os/modules-$1.img $work/$1.img"
        fs "dump /os/modules-$1.img.verity $work/$1.verity"
        [ -s "$work/$1.img" ] && [ -s "$work/$1.verity" ] || fail "the state has no os/modules-$1.img to read"
    }

    # --- the node as the image starts it: slot a, its module loaded from its own image on state.
    more=$serve
    boot $rng
    up
    heard 'kithd: init: module virtio_input loaded'
    ! said 'kithd: init: modules: ' || fail "kithd refused the image as built: $(grep -a 'kithd: init: modules: ' "$work/log")"
    slot a 1
    who
    first=$who
    keep a
    cp "$work/a.img" "$work/a0.img"
    cp "$work/a.verity" "$work/a0.verity"
    restart

    # --- a damaged module piece: refused, and the node stays on slot a with its image.
    more="kith.update=vdb $serve"
    given damaged
    up
    said 'the update is damaged: its modules-verity' || fail "a damaged module image was not refused"
    slot a 1
    who
    [ "$first" = "$who" ] || fail "after the refusal the node is another node ($first, then $who)"
    restart

    # --- the good release: its module image goes to state under slot b, the new kernel image last.
    given good
    wait "$vm" || fail "the VM did not end within ${time} s of starting"
    said 'kith OS 0.0.0-modules from vdb is in the other slot' || fail "the release with its modules was not written"
    keep b
    cmp -s "$work/b.img" "$work/next/kith-modules.img" || fail "os/modules-b.img on state is not the release's module image"
    cmp -s "$work/b.verity" "$work/next/kith-modules.img.verity" || fail "os/modules-b.img.verity on state is not the release's tree"
    cmp -s "$work/a.img" "$work/a0.img" || fail "the running slot's module image was changed by the update"
    cmp -s "$work/a.verity" "$work/a0.verity" || fail "the running slot's module tree was changed by the update"
    fs 'ls /os'
    ! grep -q '\.new' "$work/fs.out" || fail "a temporary module file is left on state: $(grep '\.new' "$work/fs.out")"
    cp "$work/b.img" "$work/b1.img"
    cp "$work/b.verity" "$work/b1.verity"

    # --- the node on slot b: the module loaded from os/modules-b.img, the slot marked good.
    more=$serve
    boot $rng
    up
    slot b 1
    heard 'kithd: init: module virtio_input loaded'
    who
    [ "$first" = "$who" ] || fail "the updated node is another node: its state did not survive ($first, then $who)"
    heard 'kithd: init: slot b is good'
    restart

    # --- a release that cannot start: its module image goes to slot a's name, slot b keeps its own.
    # (The build is reproducible: the release's module image is byte for byte the one slot a had.
    # So slot a's is taken off the disk first, with the VM off: what is there after is the update's.)
    debugfs -w -R 'rm /os/modules-a.img' "$work/disk.raw?offset=$stateoff" >"$work/fs.out" 2>&1
    fs 'ls /os'
    ! grep -q 'modules-a.img ' "$work/fs.out" || fail "slot a's module image could not be taken off the disk for the test"
    more="kith.update=vdb $serve"
    given broken
    wait "$vm" || fail "the VM did not end within ${time} s of starting"
    said 'kith OS 0.0.0-broken from vdb is in the other slot' || fail "the broken release was not written"
    keep a
    cmp -s "$work/a.img" "$work/next/kith-modules.img" || fail "os/modules-a.img on state is not the broken release's module image"
    keep b
    cmp -s "$work/b.img" "$work/b1.img" || fail "the running slot's module image was changed by the broken release"
    cmp -s "$work/b.verity" "$work/b1.verity" || fail "the running slot's module tree was changed by the broken release"

    # --- slot a does not come up: three tries, then slot b again, with the image it had.
    more=$serve once=''
    boot $rng
    heard 'kithd: init: slot a did not come up in 3 tries: this is slot b'
    slot a 3
    slot b 1
    heard 'kithd: init: module virtio_input loaded'
    who
    [ "$first" = "$who" ] || fail "after going back the node is another node ($first, then $who)"
    kill "$vm"
    echo "vm.sh: ok: a release with its module image: a damaged module piece refused with the node on slot a; the good release's image written to os/modules-b.img on state and the running slot's untouched, the node on slot b loads its module from it, marked good; a release that cannot start writes slot a's image and slot b is started again with its own"
    exit 0
