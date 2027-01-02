#!/bin/sh
# Build kith OS's disk image: the whole operating system of a node.
#
#   sh os/build.sh [--out DIR] [--spec FILE] [--secure-boot KEYDIR] [--check] [--twice]
#
# What is in it:
#   - a kernel built from kernel.org's source at a pinned version and checksum with
#     os/kernel.config: no modules, no initramfs (but for a spec with the `all` feature:
#     signed modules, NVIDIA's open ones among them, and their firmware in the root, see --spec);
#   - a root file system (squashfs, read-only) holding kithd as /sbin/init, kith, a CA
#     bundle and empty directories, with a dm-verity hash tree beside it;
#   - a unified kernel image (systemd's stub, the kernel, and the command line that
#     names the root's hash), started by systemd-boot from the ESP;
#   - a GPT disk: esp, root-a, root-b, verity-a, verity-b, config, state (ext4);
#   - the installer: a second disk image that starts kith OS with `kith.install` and
#     carries the first one whole, to copy to a machine's disk.
#
# Nothing needs root, nothing outside --out and the cache is written, and no disk is
# touched: the result is files, kith-os.raw, kith-os.qcow2, kith-os-installer.raw and kith-installer.iso.
set -eu

kernel_version=6.18.63
kernel_sha256=81764a545072d160748beff4d9de2e7d95aa9f16e8261110288f067a2cc61d71
kernel_url=https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$kernel_version.tar.xz
firmware_date=20261019
firmware_sha256=a10d1ab5baf2c74ba92e8c7cf313e691696c26bddfa6df00db795e48d70cd4ca
firmware_url=https://cdn.kernel.org/pub/linux/kernel/firmware/linux-firmware-$firmware_date.tar.xz
# NVIDIA's open GPU kernel modules, for the `all` image only: the source (built out of tree
# against that kernel's tree and signed with its key) and the release's own .run file, which is
# only read for the GSP firmware the modules load (nvidia/VERSION/gsp_*.bin: linux-firmware
# has another layout, for nouveau). Both are the files of this version, by their hashes.
nvidia_version=595.112.07
nvidia_sha256=6bf8f19b9d7fa6ca0029100fe09f8a72d413df67e08ad4428b1b358ec10d28c0
nvidia_url=https://github.com/NVIDIA/open-gpu-kernel-modules/archive/refs/tags/$nvidia_version.tar.gz
nvidia_run_sha256=1a38ecd538a2da6232a7330184063af59e9fc946c908cca555bd07909848b9f0
nvidia_run_url=https://download.nvidia.com/XFree86/Linux-x86_64/$nvidia_version/NVIDIA-Linux-x86_64-$nvidia_version.run
ca_date=2026-11-05
ca_sha256=427c064216761a1e72a8b30f0d954d08cb6e4435a82091fb865afd20c8497285
ca_url=https://curl.se/ca/cacert-$ca_date.pem
# Every time and identifier in the image comes from these, so the same inputs give the
# same bytes.
export SOURCE_DATE_EPOCH=1700000000
seed=6b697468-0000-4000-8000-00006f730001
salt=6b697468206f732076657269747920736c743a206e6f74206120736563726574
limit=$((300 * 1024 * 1024))

usage() {
    cat <<'EOF'
usage: sh os/build.sh [--out DIR] [--spec FILE] [--secure-boot KEYDIR] [--check] [--twice]

Builds DIR/kith-os.raw, DIR/kith-os.qcow2 and the installer, DIR/kith-os-installer.raw
(default DIR: target/os).
For a machine that is only reached through the system it runs: DIR/vmlinuz,
DIR/kith-install.cpio.zst and DIR/vps.sh (see os/vps.sh). For machines started from
the network by a node (`kith node netboot`): DIR/kith-netboot.efi. For a machine or a
hypervisor that only takes a CD image (UEFI, 1 GB of memory): DIR/kith-installer.iso, that
file as the El Torito EFI boot image; the installer asks its questions at the console.
Beside them, DIR/kith-os.update: what a running node is given to become this version
(it writes it into its other slot). KITH_OS_VERSION names the version built (default:
the workspace's). KITH_RELEASE_KEY (hex keys, commas between) are the keys its nodes take
releases from (/etc/kith/release-keys); without, a node takes the first release's key.
KITH_OS_BIN is a folder with the kithd and kith to put in it (default: what ci/musl.sh builds).
KITH_OS_KERNEL_DAYS (default 30): kernels in the build cache that no build has used for that many
days are removed; the one this build uses is kept.

  --out DIR   where the image and the pieces it is made of go: a directory this
              made before, or an empty one (it is emptied first)
  --spec FILE what goes into the kernel beyond os/kernel.config: a YAML file with
              `features:` (each os/features/NAME.config) and `firmware:` (paths or
              globs in linux-firmware, built in), for a node that needs a driver
              others do not (os/examples/gpu-amd.yaml). A feature that turns on
              CONFIG_MODULES (all: os/examples/all.yaml) makes the kernel sign its
              modules with a key made for this build and deleted after, and puts the
              modules and the firmware they name (`firmware: [all]`: all of
              linux-firmware) in the root's /lib/modules and /lib/firmware
  --secure-boot KEYDIR
              sign systemd-boot and every kernel image (both slots', the update's and
              the installer's) with KEYDIR/db.key and KEYDIR/db.crt, the owner's own
              key, which is only read here and never goes into an image; an owner who
              enrolls that certificate as db has the firmware check the file that
              carries the root's hash. Enrolling it is not done by kith yet (docs/guide/os.md).
              Needs sbsign and sbverify (sbsigntools)
  --check     fail unless the raw image is under 300 MB (4 GB with modules)
  --twice     build the root and the image a second time and fail unless both are
              byte for byte the same (the kernel comes from the cache both times)
  --help      this text

The first build compiles the kernel (ten minutes or so) and keeps it in
$KITH_OS_CACHE (default ~/.cache/kith-os), keyed by its version, its config and the
compiler; later builds take seconds. Needs: gcc, make, flex, bison, bc, cargo, a musl C
compiler or zig, mksquashfs, veritysetup, objcopy, systemd-repart with systemd's EFI
stub and systemd-boot, mkfs.vfat, mcopy and mmd (mtools), xorriso, mkfs.ext4, qemu-img, curl, cpio, zstd. Where bc
or mcopy is missing and nix is there, they come from nix.
EOF
}

out='' check='' twice='' spec='' sbdir=''
while [ $# -gt 0 ]; do
    case $1 in
    --help | -h) usage; exit 0 ;;
    --check) check=1; shift ;;
    --twice) twice=1; shift ;;
    --spec)
        # shellcheck disable=SC2015 # (C only reports and exits)
        [ $# -ge 2 ] && [ -f "$2" ] && [ -r "$2" ] || { echo "build.sh: --spec needs a file it can read" >&2; exit 2; }
        spec=$(realpath "$2"); shift 2 ;;
    --secure-boot)
        # shellcheck disable=SC2015 # (C only reports and exits)
        [ $# -ge 2 ] && [ -f "$2/db.key" ] && [ -r "$2/db.key" ] && [ -f "$2/db.crt" ] && [ -r "$2/db.crt" ] \
            || { echo "build.sh: --secure-boot needs a directory with a db.key and db.crt it can read" >&2; exit 2; }
        sbdir=$(realpath "$2"); shift 2 ;;
    --out)
        [ $# -ge 2 ] || { echo "build.sh: --out needs a directory" >&2; exit 2; }
        out=$2; shift 2 ;;
    *) echo "build.sh: unknown option $1 (try --help)" >&2; exit 2 ;;
    esac
done

# Keep logical paths for the feature-specific output check below, even when
# target is a link to a build disk. Resolve both without changing directories.
root=$(realpath -s -- "$(dirname "$0")/..")
[ -n "$out" ] || out=$root/target/os
# (Absolute: systemd-repart ignores a relative CopyBlocks= path and leaves the partition empty.)
mkdir -p "$out"
out=$(realpath -s -- "$out")
# KITHD_FEATURES (ci/musl.sh) builds a kithd with test-only code: only into the folder
# ci/vm.sh gives that image, so one left in the environment never makes an image that ships.
# (forge: a route a leader appends an unchecked entry by; fido2-test: a software security key
# on /dev/uhid, docs/adr-fido2.md section 2; confine-probe: `kithd confine-probe`,
# which confines itself as the serving part does, docs/adr-privilege.md.)
case "${KITHD_FEATURES:-}" in
    '') ;;
    forge) want=$root/target/os-forge ;;
    fido2-test) want=$root/target/os-fido2 ;;
    confine-probe) want=$root/target/os-probe ;;
    *) echo "build.sh: KITHD_FEATURES is set ('$KITHD_FEATURES'): it knows forge, fido2-test and confine-probe (unset it)" >&2; exit 2 ;;
esac
if [ -n "${KITHD_FEATURES:-}" ] && [ "$out" != "$want" ]; then
    echo "build.sh: KITHD_FEATURES is set ('$KITHD_FEATURES'): only for --out ${want#"$root"/}, not $out (unset it)" >&2
    exit 2
fi
cache=${KITH_OS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/kith-os}
efi=/usr/lib/systemd/boot/efi
die() { echo "build.sh: $1" >&2; exit 1; }
# (3: this machine cannot build it, which is not the image being wrong; ci/vm.sh skips.)
lacks() { echo "build.sh: needs $1" >&2; exit 3; }
# (KITH_RELEASE_KEY: the keys a node of this image takes releases from, in its signed
# root. Without, a node takes the key of the first release it is given.)
keys=''
set -f
for k in $(printf '%s' "${KITH_RELEASE_KEY:-}" | tr ',' ' '); do
    case $k in *[!0-9a-fA-F]*) die "KITH_RELEASE_KEY: '$k' is not a key (64 hex digits)" ;; esac
    [ ${#k} -eq 64 ] || die "KITH_RELEASE_KEY: '$k' is not a key (64 hex digits)"
    keys="$keys$k
"
done
set +f

# bc (the kernel's build) and mcopy (files into the ESP) are the two tools a machine
# with the rest often lacks.
if ! command -v bc >/dev/null 2>&1 || ! command -v mcopy >/dev/null 2>&1; then
    if [ -z "${KITH_OS_IN_NIX:-}" ] && command -v nix >/dev/null 2>&1; then
        export KITH_OS_IN_NIX=1
        [ -z "$check" ] || set -- "$@" --check
        [ -z "$twice" ] || set -- "$@" --twice
        [ -z "$spec" ] || set -- "$@" --spec "$spec"
        [ -z "$sbdir" ] || set -- "$@" --secure-boot "$sbdir"
        exec nix shell nixpkgs#bc nixpkgs#mtools -c sh "$0" --out "$out" "$@"
    fi
    lacks "bc and mcopy (mtools)"
fi
for tool in gcc make flex bison cargo flock objdump sfdisk mksquashfs veritysetup objcopy systemd-repart mkfs.vfat xorriso mkfs.ext4 qemu-img curl cpio zstd; do
    command -v "$tool" >/dev/null 2>&1 || lacks "$tool"
done
if [ -n "$sbdir" ]; then
    for tool in sbsign sbverify; do
        command -v "$tool" >/dev/null 2>&1 || lacks "$tool (sbsigntools: --secure-boot signs the boot loader and the kernel images)"
    done
fi
if ! [ -r "$efi/linuxx64.efi.stub" ] || ! [ -r "$efi/systemd-bootx64.efi" ]; then lacks "systemd's EFI stub and systemd-boot in $efi"; fi

mkdir -p "$out" "$cache"

# (One build at a time: checkouts share the cache, and two would write one tree.)
exec 9>"$cache/lock"
flock 9

# Keep the kernel, firmware and CA bundle under the same cache lock.
# shellcheck source=os/kernel.sh
. "$root/os/kernel.sh"
sh "$root/os/fetch.sh" "$ca_url" "$ca_sha256" "$cache/cacert-$ca_date.pem"
exec 9>&-
# (KITH_OS_BIN: a folder with kithd and kith to build from, where they are not ci/musl.sh's:
# ci/vm/handover.sh makes a release whose kithd alone differs.)
bin=${KITH_OS_BIN:-$(sh "$root/ci/musl.sh")}
# (KITH_OS_VERSION: the name of what is built, where it is not the workspace's version.)
version=${KITH_OS_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n 1)}
case $version in '' | *[!0-9A-Za-z.+-]*) die "a version is letters, digits, dots, + and -: not '$version'" ;; esac

# The VM launcher uses q35, KVM, a serial console and virtio with user networking.
# Take just those ROMs and the native runtime of the builder's system QEMU. Keep
# the interpreter and SONAME paths even on a host with /lib linked to /usr/lib.
copy_qemu() (
    [ "$(uname -m)" = x86_64 ] || die "vms needs an x86_64 build host"
    unset LD_LIBRARY_PATH LD_PRELOAD LD_AUDIT
    emulator=/usr/bin/qemu-system-x86_64
    [ -x "$emulator" ] || die "vms needs $emulator"
    "$emulator" -netdev help | grep -qx user || die "vms needs QEMU with user networking"
    install -Dm755 "$emulator" "$r$emulator"
    ln -s "../usr/bin/qemu-system-x86_64" "$r/bin/qemu-system-x86_64"
    LC_ALL=C ldd "$emulator" >"$w/qemu.ldd" || die "vms: cannot list QEMU libraries"
    ! grep -q 'not found' "$w/qemu.ldd" || die "vms: missing QEMU libraries (see $w/qemu.ldd)"
    awk '{ for (i=1; i<=NF; i++) if (substr($i,1,1)=="/") print $i }' "$w/qemu.ldd" >"$w/qemu.libs"
    [ -s "$w/qemu.libs" ] || die "vms: no QEMU libraries in $w/qemu.ldd"
    while IFS= read -r lib; do
        case $lib in
            */../*) die "vms: unexpected QEMU library path: $lib" ;;
            /lib/* | /lib64/* | /usr/lib/* | /usr/lib64/*) install -Dm755 "$lib" "$r$lib" ;;
            *) die "vms: expected system QEMU libraries, got $lib" ;;
        esac
    done <"$w/qemu.libs"
    rm "$w/qemu.ldd" "$w/qemu.libs"
    for rom in bios-256k.bin kvmvapic.bin linuxboot_dma.bin efi-virtio.rom; do
        for dir in /usr/share/qemu /usr/share/qemu-firmware /usr/share/seabios /usr/lib/ipxe/qemu; do
            [ -f "$dir/$rom" ] || continue
            install -Dm644 "$dir/$rom" "$r/usr/share/qemu/$rom"
            continue 2
        done
        die "vms: missing QEMU firmware $rom"
    done
)

# shellcheck source=os/media.sh
. "$root/os/media.sh"

# One slot's worth of system, and the disk around it, into DIR.
assemble() { # DIR
    w=$1
    mkdir -p "$w"
    # Emptied first, so only a directory that is this script's, or an empty one.
    if [ -n "$(ls -A "$w")" ] && ! [ -e "$w/.kith-os" ]; then die "$w has other things in it: not emptying it"; fi
    find "$w" -mindepth 1 -delete
    : >"$w/.kith-os"

    # The root: what a node runs, and the places things are mounted.
    r=$w/root
    mkdir -p "$r/sbin" "$r/bin" "$r/etc/ssl/certs" "$r/proc" "$r/sys" "$r/dev" "$r/run" "$r/tmp" "$r/var/lib/kith"
    cp "$bin/kithd" "$r/sbin/init"
    cp "$bin/kith" "$r/bin/kith"
    if [ -n "$with_qemu" ]; then copy_qemu; fi
    cp "$cache/cacert-$ca_date.pem" "$r/etc/ssl/certs/ca-certificates.crt"
    ln -s /run/resolv.conf "$r/etc/resolv.conf"
    printf 'NAME="kith OS"\nID=kith\nVERSION_ID=%s\nPRETTY_NAME="kith OS %s"\n' "$version" "$version" >"$r/etc/os-release"
    if [ -n "$keys" ]; then
        mkdir -p "$r/etc/kith"
        printf '%s' "$keys" >"$r/etc/kith/release-keys"
    fi
    # The file system an encrypted Volume starts as: a node has no mkfs, so kithd writes
    # this one under the volume's key and grows it (crates/kithd/src/encrypted.rs). 4 KiB
    # blocks and an inode for 32 KiB once it has grown; the same bytes at every build.
    mkdir -p "$r/usr/share/kith"
    truncate -s 8M "$r/usr/share/kith/volume.ext4"
    E2FSPROGS_FAKE_TIME=$SOURCE_DATE_EPOCH mkfs.ext4 -q -b 4096 -N 4096 -L kith-volume -U "$seed" \
        -E "hash_seed=$seed,root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0" "$r/usr/share/kith/volume.ext4" >&2
    # A blank state partition needs the same project quotas and inode count
    # as 40-state below. A volume seed has neither. The zero space compresses.
    truncate -s 32M "$r/usr/share/kith/state.ext4"
    E2FSPROGS_FAKE_TIME=$SOURCE_DATE_EPOCH mkfs.ext4 -q -b 4096 -N 8192 -O quota,project -L state -U "$seed" \
        -E "hash_seed=$seed,root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0" "$r/usr/share/kith/state.ext4" >&2
    # The same for a second disk's data (docs/adr-second-disk.md, section 4), with room kept for
    # the descriptor blocks of a disk of 2^30 blocks (4 TiB): an ext4 grows online only as far
    # as it reserved, and one made this small reserves little. The grow is one transaction that
    # holds every reserved descriptor block (512 here), and a journal allows a transaction a
    # quarter of itself: the default one of a file system this small (4 MiB) is too small for it
    # (ENOSPC at the grow, seen in a VM), so -J size=16 (4096 blocks). crates/kithd/src/data_disk/seed.rs
    # pins these parameters (resize= is its CEILING); zeros squash to nothing in the root.
    truncate -s 64M "$r/usr/share/kith/data.ext4"
    E2FSPROGS_FAKE_TIME=$SOURCE_DATE_EPOCH mkfs.ext4 -q -b 4096 -N 4096 -J size=16 -L kith-data -U "$seed" \
        -E "hash_seed=$seed,root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0,resize=1073741824" "$r/usr/share/kith/data.ext4" >&2
    msize=0 fsize=0 mimg=0 rootmods=$modules
    if [ -n "$mstate" ]; then
        # Modules on the state partition: not in the root. Their own squashfs and verity tree,
        # which the root pins (hash, salt, sizes: /usr/share/kith/modules) and the state
        # partition carries as os/modules-a.img and os/modules-a.img.verity; kithd maps it
        # through dm-verity once the state is mounted (crates/kithd/src/modules.rs).
        rootmods=''
        [ -r "$mods/lib/modules/$(ls "$mods/lib/modules")/modules.alias" ] || die "$mods has no modules: the kernel in the cache is not this build's"
        # (The config was asked in --spec; the modules built are asked here: not one of the disk,
        # the network, the root's file systems or dm-verity, which are up before the state is.)
        bad=$(find "$mods/lib/modules" -name '*.ko' | grep -E '/kernel/(drivers/(block|net|ata|nvme|scsi|mmc|md|usb/storage)|fs/(ext4|squashfs|jbd2|overlayfs))' | head -n 3) || true
        [ -z "$bad" ] || die "'# modules: state' with a driver the state needs to be mounted, as a module: $bad"
        mi=$w/modules-image
        mkdir -p "$mi/lib/firmware"
        cp -a "$mods/lib/modules" "$mi/lib/modules"
        if [ -n "$mfw" ]; then
            (cd "$fwall" && cpio -pd --quiet "$mi/lib/firmware") <"$fwlist"
            find "$mi/lib/firmware" -xtype l -delete
        fi
        find "$mi/lib/firmware" -maxdepth 0 -empty -delete
        find "$mi/lib" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
        [ -z "$(find "$mi" \( -name '*.pem' -o -name 'signing_key*' \))" ] || die "a key is in the modules image"
        ! grep -rlaE -e '-----BEGIN [A-Z ]*PRIVATE KEY' "$mi/lib/modules" || die "a private key is in the modules"
        msize=$(du -sb "$mi/lib/modules" | cut -f 1)
        fsize=$(du -sb "$mi/lib/firmware" 2>/dev/null | cut -f 1) || fsize=0
        fsize=${fsize:-0}
        chmod -R u=rwX,go=rX "$mi"
        mksquashfs "$mi" "$w/kith-modules.img" -comp zstd -Xcompression-level 19 -all-root -noappend -no-xattrs -quiet -no-progress
        veritysetup format "$w/kith-modules.img" "$w/kith-modules.img.verity" --salt="$salt" --uuid="$seed" >"$w/verity-modules.txt"
        mhash=$(awk '/^Root hash/ { print $3 }' "$w/verity-modules.txt")
        mimg=$(stat -c %s "$w/kith-modules.img")
        # shellcheck disable=SC2015 # (C only reports and exits)
        [ -n "$mhash" ] && [ $((mimg % 4096)) -eq 0 ] || die "the modules image: no root hash, or not whole blocks"
        printf 'hash=%s\nsalt=%s\nsize=%s\nverity=%s\n' "$mhash" "$salt" "$mimg" "$(stat -c %s "$w/kith-modules.img.verity")" >"$r/usr/share/kith/modules"
        # (Where repart's CopyFiles= takes them from.)
        mkdir -p "$w/state-files/os"
        cp "$w/kith-modules.img" "$w/state-files/os/modules-a.img"
        cp "$w/kith-modules.img.verity" "$w/state-files/os/modules-a.img.verity"
        find "$mi" -delete
    fi
    if [ -n "$rootmods" ]; then
        # The modules (signed, with depmod's index and the list of what is built in, so the
        # loader skips those) and the firmware they name, in the root: it is checked block
        # by block, and the 64 MB ESP stays as it is.
        [ -r "$mods/lib/modules/$(ls "$mods/lib/modules")/modules.alias" ] || die "$mods has no modules: the kernel in the cache is not this build's"
        mkdir -p "$r/lib/firmware"
        cp -a "$mods/lib/modules" "$r/lib/modules"
        # (Links stay links, as in linux-firmware: a file once, under both its names.)
        (cd "$fwall" && cpio -pd --quiet "$r/lib/firmware") <"$fwlist"
        # (A link whose file the list lacks is not kept.)
        find "$r/lib/firmware" -xtype l -delete
        # NVIDIA's GSP firmware, where the modules ask for it: nvidia/VERSION/ (VERSION is the
        # modules' own, which they are built from the source of).
        mkdir -p "$r/lib/firmware/nvidia/$nvidia_version"
        cp "$nvfw"/firmware/gsp_*.bin "$r/lib/firmware/nvidia/$nvidia_version/"
        for f in gsp_ga10x gsp_tu10x; do
            [ -s "$r/lib/firmware/nvidia/$nvidia_version/$f.bin" ] || die "no NVIDIA $f.bin in the root's /lib/firmware"
        done
        find "$r/lib" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
        # Not a key anywhere in the root (its CA bundle is a .crt).
        [ -z "$(find "$r" \( -name '*.pem' -o -name 'signing_key*' \))" ] || die "a key is in the root"
        ! grep -rlaE -e '-----BEGIN [A-Z ]*PRIVATE KEY' "$r/lib/modules" || die "a private key is in the modules"
        # The firmware a module names (modinfo -F firmware) is in the root, by that name: shown
        # for the two drivers everyone asks about, and there must be some.
        for m in amdgpu iwlwifi; do
            ko=$(find "$r/lib/modules" -name "$m.ko")
            [ -n "$ko" ] || continue
            named=$(modinfo -F firmware "$ko" | wc -l)
            have=$(modinfo -F firmware "$ko" | while read -r f; do [ ! -e "$r/lib/firmware/$f" ] || echo "$f"; done | wc -l)
            echo "build.sh: $m.ko names $named firmware files, $have of them in /lib/firmware" >&2
            [ "$have" -gt 0 ] || die "$m.ko: none of the firmware it names is in the root's /lib/firmware"
        done
        msize=$(du -sb "$r/lib/modules" | cut -f 1)
        fsize=$(du -sb "$r/lib/firmware" | cut -f 1)
    fi
    # (Modules on state are not in the root, not one: they are checked there, or not loaded.)
    [ -z "$mstate" ] || [ -z "$(find "$r" \( -name '*.ko' -o -name '*.ko.*' \))" ] || die "a .ko is in the root of a build with modules on state: $(find "$r" -name '*.ko*' | head -n 3)"
    chmod -R u=rwX,go=rX "$r"
    mksquashfs "$r" "$w/root.squashfs" -comp zstd -Xcompression-level 19 -all-root -noappend -no-xattrs -quiet -no-progress
    veritysetup format "$w/root.squashfs" "$w/root.verity" --salt="$salt" --uuid="$seed" >"$w/verity.txt"
    hash=$(awk '/^Root hash/ { print $3 }' "$w/verity.txt")
    blocks=$(($(stat -c %s "$w/root.squashfs") / 4096))

    make_media
}

assemble "$out"
size=$(stat -c %s "$out/kith-os.raw")
sizes="kernel $kernel_version, $(($(stat -c %s "$kernel") / 1024 / 1024)) MB; root $(($(stat -c %s "$out/root.squashfs") / 1024 / 1024)) MB"
[ -z "$modules" ] || sizes="$sizes (modules $((msize / 1024 / 1024)) MB and firmware $((fsize / 1024 / 1024)) MB, before compression)"
[ -z "$mstate" ] || sizes="$sizes; modules image $(stat -c %s "$out/kith-modules.img") bytes and its tree $(stat -c %s "$out/kith-modules.img.verity"), on the state partition"
echo "build.sh: $out/kith-os.raw: $((size / 1024 / 1024)) MB ($(($(stat -c %s "$out/kith-os.qcow2") / 1024 / 1024)) MB as qcow2); $sizes"
if [ -n "$check" ]; then
    [ "$size" -lt "$limit" ] || die "the image is $size bytes: over $((limit / 1024 / 1024)) MB"
    qemu-img compare -q -f raw -F qcow2 "$out/kith-os.raw" "$out/kith-os.qcow2" || die "the qcow2 image is not the raw one"
fi
if [ -n "$twice" ]; then
    assemble "$out/again"
    for piece in root.squashfs root.verity kith-a.efi kith-b.efi kith-install.efi kith-os.update esp.img kith-os.raw kith-os-installer.raw kith-install.cpio.zst kith-netboot.efi kith-installer.iso; do
        cmp "$out/$piece" "$out/again/$piece" || die "$piece differs between two builds"
    done
    [ -z "$mstate" ] || for piece in kith-modules.img kith-modules.img.verity; do
        cmp "$out/$piece" "$out/again/$piece" || die "$piece differs between two builds"
    done
    find "$out/again" -delete
    echo "build.sh: two builds, the same bytes"
fi
