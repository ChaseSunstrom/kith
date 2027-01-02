# shellcheck shell=sh
# The boot files, update, disks and installer for the verified root that
# assemble just built in $w. Called once for each build under --twice.
make_media() { # ROOT_HASH BLOCKS
    hash=${1:?} blocks=${2:?}
    : "${w:?}" "${r:?}" "${kernel:?}" "${efi:?}" "${bin:?}" "${root:?}"
    : "${salt:?}" "${seed:?}" "${version:?}"

    # The kernel is told its root's hash on its command line, which is inside the one
    # file the firmware starts: change the root and it is refused, block by block. One
    # such file per slot, since the command line names the slot's partitions.
    #
    # The sections go above the stub's own, at the addresses systemd's ukify uses for
    # this stub: a stub laid out otherwise is refused here, not at boot.
    objdump -h "$efi/linuxx64.efi.stub" | awk '$1 ~ /^[0-9]+$/ { print $3, $4 }' | while read -r size at; do
        [ $((0x$at + 0x$size)) -le $((0x14dfc0000)) ] || die "systemd's EFI stub here is laid out otherwise than this script knows"
    done
    # (No version in the kernel image's own os-release: the boot loader would order the
    # slots by it, and a node told to go to an older release would never start it. The
    # order is the N in the file's name, which the node gives it: crates/kithd/src/os.rs.)
    printf 'NAME="kith OS"\nID=kith\nPRETTY_NAME="kith OS"\n' >"$w/osrel"
    # KITH_OS_BIN may supply an older daemon. Only advertise the capability
    # when the installed daemon carries the declaration its slot check uses.
    if LC_ALL=C grep -aFq 'KITH_IN_PLACE=1' "$r/sbin/init"; then
        printf 'KITH_IN_PLACE=1\n' >>"$w/osrel"
    fi
    # With --secure-boot: the owner's db key signs the file and the owner's certificate must
    # verify it, so a file the firmware would refuse is never put in an ESP or an update.
    # (The signature is added after the sections are, so the hashes above do not change.)
    sign() { # FILE
        [ -z "$sbdir" ] || {
            sbsign --key "$sbdir/db.key" --cert "$sbdir/db.crt" --output "$1.signed" "$1" >/dev/null || die "sbsign could not sign $1"
            mv "$1.signed" "$1"
            sbverify --cert "$sbdir/db.crt" "$1" >/dev/null || die "$1 does not verify against $sbdir/db.crt"
        }
    }
    cmdline() { # SLOT BLOCKS HASH
        table="root,,,ro,0 $(($2 * 8)) verity 1 PARTLABEL=root-$1 PARTLABEL=verity-$1 4096 4096 $2 1 sha256 $3 $salt"
        printf '%s' "console=ttyS0 console=tty0 dm-mod.create=\"$table\" dm-mod.waitfor=PARTLABEL=root-$1,PARTLABEL=verity-$1 root=/dev/dm-0 ro rootwait kith.slot=$1"
    }
    for slot in a b; do
        cmdline "$slot" "$blocks" "$hash" >"$w/cmdline-$slot"
        objcopy \
            --add-section .osrel="$w/osrel" --change-section-vma .osrel=0x14dfc0000 \
            --add-section .cmdline="$w/cmdline-$slot" --change-section-vma .cmdline=0x14dfd0000 \
            --add-section .linux="$kernel" --change-section-vma .linux=0x14e000000 \
            "$efi/linuxx64.efi.stub" "$w/kith-$slot.efi"
        sign "$w/kith-$slot.efi"
        touch -d "@$SOURCE_DATE_EPOCH" "$w/kith-$slot.efi"
    done
    # The installer's: slot a's, told to install and not to serve (crates/kithd/src/install.rs),
    # with its root and verity tree under labels of their own. The kernel takes the first
    # partition with a label, and a disk that already has kith OS has a root-a: the stick's
    # hash on that disk's root is a panic (T-1064).
    sed 's/PARTLABEL=root-a/PARTLABEL=install-root/g; s/PARTLABEL=verity-a/PARTLABEL=install-verity/g' \
        "$w/cmdline-a" | tr -d '\n' >"$w/cmdline-install"
    printf ' kith.install' >>"$w/cmdline-install"
    grep -q 'PARTLABEL=install-root PARTLABEL=install-verity' "$w/cmdline-install" || die "the installer's command line names the disk's root"
    objcopy \
        --add-section .osrel="$w/osrel" --change-section-vma .osrel=0x14dfc0000 \
        --add-section .cmdline="$w/cmdline-install" --change-section-vma .cmdline=0x14dfd0000 \
        --add-section .linux="$kernel" --change-section-vma .linux=0x14e000000 \
        "$efi/linuxx64.efi.stub" "$w/kith-install.efi"
    sign "$w/kith-install.efi"
    touch -d "@$SOURCE_DATE_EPOCH" "$w/kith-install.efi"
    # What tells a node a kithd-only update from a full one (the header's `kithd` object,
    # crates/kithd/src/os.rs): the digests of kithd; of the boot file but for the root's own
    # hash (the kernel, the stub, its os-release and the command line with no hash or size
    # in it); and of the root but for kithd (/sbin/init) and its os-release, which names the
    # version (sorted, owner and time fixed, as the squashfs is).
    kithd_sum=$(sha256sum "$bin/kithd" | cut -d ' ' -f 1)
    # (--secure-boot: the certificate is in the digest, so an update that only signs, or changes the
    # key, is not taken for a kithd-only one; without it the digest is what it was.)
    kernel_sum=$({ cmdline a 0 0; cat "$kernel" "$efi/linuxx64.efi.stub" "$w/osrel"; [ -z "$sbdir" ] || cat "$sbdir/db.crt"; } | sha256sum | cut -d ' ' -f 1)
    rest_sum=$(tar -C "$r" --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
        --exclude=./sbin/init --exclude=./etc/os-release -cf - . | sha256sum | cut -d ' ' -f 1)
    # What a node of an older version is given to become this one (os/update.sh).
    # (With modules on state, the update carries their image and tree too: the node writes them to
    # its state partition under the other slot, os/update.sh --modules.)
    if [ -n "$mstate" ]; then
        sh "$root/os/update.sh" --modules "$w/kith-modules.img" "$w/kith-modules.img.verity" "$version" "$hash" "$w/root.squashfs" "$w/root.verity" "$w/kith-a.efi" "$w/kith-b.efi" "$kithd_sum" "$kernel_sum" "$rest_sum" >"$w/kith-os.update"
    else
        sh "$root/os/update.sh" "$version" "$hash" "$w/root.squashfs" "$w/root.verity" "$w/kith-a.efi" "$w/kith-b.efi" "$kithd_sum" "$kernel_sum" "$rest_sum" >"$w/kith-os.update"
    fi

    # The ESP, made here and not by repart: FAT16 at 64 MB, where repart insists on 260.
    # The installer's is the same with its own kernel image.
    truncate -s 64M "$w/esp.img" "$w/esp-install.img"
    mkfs.vfat --invariant -i 6B697468 -n KITH-ESP "$w/esp.img" >/dev/null
    mkfs.vfat --invariant -i 6B697469 -n KITH-INST "$w/esp-install.img" >/dev/null
    printf 'timeout 0\neditor no\n' >"$w/loader.conf"
    touch -d "@$SOURCE_DATE_EPOCH" "$w/loader.conf"
    cp -p "$efi/systemd-bootx64.efi" "$w/boot.efi"
    sign "$w/boot.efi"
    touch -d "@$SOURCE_DATE_EPOCH" "$w/boot.efi"
    mmd -i "$w/esp.img" ::EFI ::EFI/BOOT ::EFI/Linux ::loader
    mcopy -m -i "$w/esp.img" "$w/boot.efi" ::EFI/BOOT/BOOTX64.EFI
    # (kith-N-SLOT: the boot loader starts the highest N that has tries left; an update
    # is added as N+1 with three tries, see crates/kithd/src/os.rs.)
    mcopy -m -i "$w/esp.img" "$w/kith-a.efi" ::EFI/Linux/kith-1-a.efi
    mcopy -m -i "$w/esp.img" "$w/loader.conf" ::loader/loader.conf
    mmd -i "$w/esp-install.img" ::EFI ::EFI/BOOT ::EFI/Linux ::loader
    mcopy -m -i "$w/esp-install.img" "$w/boot.efi" ::EFI/BOOT/BOOTX64.EFI
    mcopy -m -i "$w/esp-install.img" "$w/kith-install.efi" ::EFI/Linux/kith-install.efi
    mcopy -m -i "$w/esp-install.img" "$w/loader.conf" ::loader/loader.conf

    # The disk. root-b and verity-b are empty: an update fills them (and has room to
    # be bigger than this one).
    d=$w/repart.d
    mkdir "$d"
    part() { # FILE TYPE LABEL SIZE [more lines]
        f=$d/$1.conf
        printf '[Partition]\nType=%s\nLabel=%s\nSizeMinBytes=%s\nSizeMaxBytes=%s\n' "$2" "$3" "$4" "$4" >"$f"
        shift 4
        for line; do echo "$line" >>"$f"; done
    }
    # (88 MB and 4 MB; with modules, the root's size and a quarter more and 64 MB, and its
    # tree's size and 4 MB, for the next version to be bigger.)
    rootsz=88M veritysz=4M
    if [ -n "$rootmods" ]; then
        s=$(stat -c %s "$w/root.squashfs")
        # shellcheck disable=SC2017 # (whole MB: the 5/4 is room, not precision)
        rootsz=$((s / 1048576 * 5 / 4 + 64))M
        # shellcheck disable=SC2017 # (as above)
        veritysz=$(($(stat -c %s "$w/root.verity") / 1048576 * 5 / 4 + 4))M
    fi
    part 10-esp esp esp 64M "CopyBlocks=$w/esp.img"
    part 20-root-a root-x86-64 root-a "$rootsz" "CopyBlocks=$w/root.squashfs"
    part 21-root-b root-x86-64 root-b "$rootsz"
    part 30-verity-a root-x86-64-verity verity-a "$veritysz" "CopyBlocks=$w/root.verity"
    part 31-verity-b root-x86-64-verity verity-b "$veritysz"
    # (config: what the installer was told of this node, read at each start as more of
    # the kernel command line. Empty here.)
    part 35-config linux-generic config 1M
    # (state: 32 MB here, and as long as the rest of the disk it is written to from the
    # node's first start there (crates/kithd/src/gpt.rs). Its file system grows with it,
    # 128 MB at a time, each with as many inodes as this first part has: 8192, one for
    # every 16 KiB, which is what the images of containers need.)
    # (With modules on state: room for the image and its tree, and the 32 MB. Its files are
    # put in by repart as os/modules-a.img(+.verity), the slot a system's; slot b's comes with an update.)
    statesz=32M statefiles=''
    if [ -n "$mstate" ]; then
        statesz=$((($(stat -c %s "$w/kith-modules.img") + $(stat -c %s "$w/kith-modules.img.verity")) / 1048576 + 33))M
        statefiles="CopyFiles=$w/state-files/os:/os"
    fi
    # shellcheck disable=SC2086 # (unquoted on purpose: empty is no argument at all)
    part 40-state linux-generic state "$statesz" "Format=ext4" $statefiles
    # (project: each pod's writable files are a project of their own, and quota keeps
    # the count and the limit of each: T-0470.)
    SYSTEMD_REPART_MKFS_OPTIONS_EXT4='-N 8192 -O quota,project' systemd-repart --empty=create --size=auto --dry-run=no --seed="$seed" --definitions="$d" "$w/kith-os.raw" >"$w/repart.log" 2>&1 \
        || { cat "$w/repart.log" >&2; die "systemd-repart failed"; }
    ! grep -q "ignoring" "$w/repart.log" || { grep "ignoring" "$w/repart.log" >&2; die "systemd-repart left something out"; }
    qemu-img convert -f raw -O qcow2 "$w/kith-os.raw" "$w/kith-os.qcow2"

    # The installer: enough of kith OS to start (its ESP, a root and its verity tree), and
    # the image above, whole, in a partition: installing is copying that to a disk.
    d=$w/repart-install.d
    mkdir "$d"
    part 10-esp esp esp 64M "CopyBlocks=$w/esp-install.img"
    part 20-root-a root-x86-64 install-root "$rootsz" "CopyBlocks=$w/root.squashfs"
    part 30-verity-a root-x86-64-verity install-verity "$veritysz" "CopyBlocks=$w/root.verity"
    part 50-payload linux-generic payload "$(($(stat -c %s "$w/kith-os.raw") / 1048576 + 1))M" "CopyBlocks=$w/kith-os.raw"
    systemd-repart --empty=create --size=auto --dry-run=no --seed="$seed" --definitions="$d" "$w/kith-os-installer.raw" >"$w/repart-install.log" 2>&1 \
        || { cat "$w/repart-install.log" >&2; die "systemd-repart failed (the installer)"; }
    ! grep -q "ignoring" "$w/repart-install.log" || { grep "ignoring" "$w/repart-install.log" >&2; die "systemd-repart left something out"; }

    # The installer for a machine that can only be reached through the system it runs
    # (os/vps.sh): the kernel, and a memory disk with the same root and the image as a
    # file. The kernel unpacks it and starts /init: no disk is needed to get there.
    i=$w/initramfs
    mkdir "$i"
    if [ -n "$rootmods" ]; then
        # (Not the modules and the firmware: it installs the image it carries, it runs nothing.)
        for e in "$r"/*; do [ "$e" = "$r/lib" ] || cp -a "$e" "$i/"; done
    else
        cp -a "$r/." "$i/"
    fi
    ln -s sbin/init "$i/init"
    cp "$w/kith-os.raw" "$i/payload"
    find "$i" -exec touch -h -d @0 {} +
    # (To a file first: in a pipe, a cpio that failed would leave half an archive unnoticed.)
    (cd "$i" && find . | LC_ALL=C sort | cpio -o -H newc --reproducible --owner=0:0 --quiet) >"$w/kith-install.cpio"
    zstd -19 -T1 -q --rm "$w/kith-install.cpio"
    find "$i" -delete
    cp "$kernel" "$w/vmlinuz"
    cp "$root/os/vps.sh" "$w/vps.sh"

    # For a machine started from the network (crates/kithd/src/netboot.rs): one file its
    # firmware fetches and starts. The kernel, and as its memory disk the installer's
    # with, before it and not compressed, an answers file of 4096 bytes that says
    # nothing: the node that serves the file writes each machine's answers over it.
    a=$w/answers
    mkdir "$a"
    { printf '#kith-netboot-answers#\n'; head -c 4072 /dev/zero | tr '\0' '#'; printf '\n'; } >"$a/kith-install.yaml"
    touch -h -d @0 "$a" "$a/kith-install.yaml"
    (cd "$a" && echo kith-install.yaml | cpio -o -H newc --reproducible --owner=0:0 --quiet) >"$w/answers.cpio"
    cat "$w/answers.cpio" "$w/kith-install.cpio.zst" >"$w/netboot.initrd"
    find "$a" -delete
    # (The memory disk goes on the next 16 MB after the kernel: a spec's kernel is bigger.)
    initrd_at=$(printf '0x%x' $((0x14e000000 + ($(stat -c %s "$kernel") / 0x1000000 + 1) * 0x1000000)))
    printf 'console=ttyS0 console=tty0 kith.install' >"$w/cmdline-netboot"
    objcopy \
        --add-section .osrel="$w/osrel" --change-section-vma .osrel=0x14dfc0000 \
        --add-section .cmdline="$w/cmdline-netboot" --change-section-vma .cmdline=0x14dfd0000 \
        --add-section .linux="$kernel" --change-section-vma .linux=0x14e000000 \
        --add-section .initrd="$w/netboot.initrd" --change-section-vma .initrd="$initrd_at" \
        "$efi/linuxx64.efi.stub" "$w/kith-netboot.efi"
    touch -d "@$SOURCE_DATE_EPOCH" "$w/kith-netboot.efi"

    # For a machine or hypervisor that takes only a CD image (T-0105): the same file as the
    # one boot image of an El Torito entry for UEFI, a FAT image the size of the file and 4 MB.
    # The installer asks at the console, as from a stick: a CD cannot hold answers.
    cd_dir=$w/iso
    mkdir "$cd_dir"
    cd_size=$((($(stat -c %s "$w/kith-netboot.efi") + 4 * 1024 * 1024 + 1024 * 1024 - 1) / 1024 / 1024 * 1024 * 1024))
    truncate -s "$cd_size" "$cd_dir/efi.img"
    mkfs.vfat --invariant -i 6B697461 -n KITH-ISO "$cd_dir/efi.img" >/dev/null
    mmd -i "$cd_dir/efi.img" ::EFI ::EFI/BOOT
    mcopy -m -i "$cd_dir/efi.img" "$w/kith-netboot.efi" ::EFI/BOOT/BOOTX64.EFI
    touch -d "@$SOURCE_DATE_EPOCH" "$cd_dir/efi.img" "$cd_dir"
    xorriso -as mkisofs -iso-level 3 -V KITH-INST -e efi.img -no-emul-boot -o "$w/kith-installer.iso" "$cd_dir" >"$w/xorriso.log" 2>&1 \
        || { cat "$w/xorriso.log" >&2; die "xorriso failed"; }
    find "$cd_dir" -delete
    # (With the firmware the root dir is a GB the image has: kept only where it is small.)
    [ -z "$rootmods" ] || find "$r" -delete
}
