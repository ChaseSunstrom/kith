# shellcheck shell=sh
# Sourced by build.sh with the cache locked. Read the spec, prepare the kernel,
# modules and firmware, and keep the signing key cleanup in the building shell.
: "${root:?source this file from os/build.sh}" "${cache:?}" "${out:?}"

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

# The spec: `features:` and `firmware:`, each a list, `[a, b]` or one `- a` a line. Any
# other line is refused, so a misspelt key is not a feature left out in silence.
spec_list() { # KEY
    awk -v key="$1" '
        { sub(/(^|[ \t]+)#.*/, ""); gsub(/["\047]/, "") }
        /^[ \t]*$/ { next }
        /^[a-z]+:/ {
            k = $0; sub(/:.*/, "", k); v = $0; sub(/^[a-z]+:[ \t]*/, "", v)
            if (k != "features" && k != "firmware") { print "?" $0; next }
            inside = k == key; open = 0
            if (v ~ /^\[.*\]$/) { if (inside) { gsub(/[][ \t]/, "", v); n = split(v, a, ","); for (i = 1; i <= n; i++) if (a[i] != "") print a[i] } }
            else if (v != "") print "?" $0
            else open = 1
            next
        }
        # (An item under no `key:` of its own is refused, not dropped.)
        /^[ \t]+-[ \t]+[^ \t]+[ \t]*$/ { if (!open) print "?" $0; else if (inside) { sub(/^[ \t]+-[ \t]+/, ""); sub(/[ \t]+$/, ""); print }; next }
        { print "?" $0 }
    ' "$spec"
}
kconfig=$cache/kernel.config.$$
# (The key a kernel with modules signs them with is made in its build tree: gone from it on
# any way out of this script the trap sees (not SIGKILL: a tree that is gone on from has its
# key removed before make). Made anew, if the build is run again.)
tree=''
trap 'rm -f "$kconfig"; [ -z "$tree" ] || rm -f "$tree/certs/signing_key.pem"' EXIT
trap 'exit 1' HUP INT TERM
cp "$root/os/kernel.config" "$kconfig"
fwdir=$cache/firmware-$firmware_date
firmware='' modules='' fwextra='' mstate='' with_qemu=''
if [ -n "$spec" ]; then
    features=$(spec_list features)
    bad=$(printf '%s\n' "$features" | grep '^?' | head -n 1) || true
    [ -z "$bad" ] || die "--spec: not a feature, a firmware or a list item: '${bad#?}'"
    # (Globs are words here, not this directory's files.)
    set -f
    # A feature is a piece of kernel config; its `# firmware:` lines are what its driver
    # loads, so a spec that names the feature need not name them.
    globs=$(spec_list firmware)
    set --
    for f in $features; do
        case $f in *[!a-z0-9-]*) die "--spec: '$f' is not a feature's name" ;; esac
        # shellcheck disable=SC2012 # (ls of a fixed directory, for a message)
        [ -r "$root/os/features/$f.config" ] ||
            die "--spec: no feature '$f' (os/features has: $(cd "$root/os/features" && ls | sed 's/\.config$//' | tr '\n' ' '))"
        # (uhid-test puts /dev/uhid in the kernel: only for the image of the fido2 test, which
        # has the software key that opens it, and which ships nowhere.)
        [ "$f" != uhid-test ] || [ "$out" = "$root/target/os-fido2" ] ||
            die "--spec: the feature uhid-test (CONFIG_UHID) is for --out target/os-fido2 only, not $out"
        set -- "$@" "$f"
        { echo "# --spec: $f"; cat "$root/os/features/$f.config"; } >>"$kconfig"
        # (`# modules: state`: its modules go to the state partition, in an image the root pins.)
        ! grep -qx '# modules: state' "$root/os/features/$f.config" || mstate=1
        ! grep -qx '# qemu: yes' "$root/os/features/$f.config" || with_qemu=1
        globs="$globs
$(sed -n 's/^# firmware:[ \t]*//p' "$root/os/features/$f.config")"
    done
    # (A feature's `# conflicts:` line names the features it does not go with, and why is in its
    # file: all.config has modules, and gpu-amd-phoenix builds the same driver in, so merged the
    # one would be =y and =m by the order of the lines. A spec naming both is refused.)
    # (os/conflicts.sh is the check, and is tested: ci/os-conflicts-test.sh.)
    sh "$root/os/conflicts.sh" "$root" "$@" || exit 1
    # shellcheck disable=SC2086 # (a list of globs, split on purpose; globbing is off)
    globs=$(printf '%s\n' $globs | LC_ALL=C sort -u)
    for g in $globs; do
        case $g in /* | *..* | *[!A-Za-z0-9_./*+-]*) die "--spec: '$g' is not a path in linux-firmware" ;; esac
    done
    # With modules (the last word on CONFIG_MODULES in the config is =y), the firmware is
    # not built in: the drivers load it from the root when they start, so the root has
    # the files the modules name (modinfo -F firmware), and the whole of linux-firmware
    # for `all`.
    [ "$(grep -E '^(CONFIG_MODULES=y|# CONFIG_MODULES is not set)$' "$kconfig" | tail -n 1)" != CONFIG_MODULES=y ] || modules=1
    # Modules on the state partition are read once the root has mounted the state, so the
    # drivers of the disk and the network are never among them (this asks the config; the
    # modules built are asked again, in assemble).
    if [ -n "$mstate" ]; then
        [ -n "$modules" ] || die "--spec: '# modules: state' is for a kernel with modules (CONFIG_MODULES=y)"
        ! printf '%s\n' "$features" | grep -qx all || die "--spec: '# modules: state' and 'all' do not go together (all keeps its modules in the root)"
        netblk=$(grep -E '^CONFIG_(VIRTIO_(BLK|NET)|BLK_DEV[A-Z0-9_]*|NVME[A-Z0-9_]*|ATA[A-Z0-9_]*|SATA_[A-Z0-9_]*|PATA_[A-Z0-9_]*|SCSI[A-Z0-9_]*|MMC[A-Z0-9_]*|USB_STORAGE|MD[A-Z0-9_]*|DM_[A-Z0-9_]*|EXT4_FS|SQUASHFS[A-Z0-9_]*|NETDEVICES|ETHERNET|NET_VENDOR_[A-Z0-9_]*|E1000E?|IGBV?F?|IGC|IXGBEV?F?|R8169|TIGON3|BNX2X?|MLX[45][A-Z0-9_]*|ATL1[A-Z0-9_]*|ALX|WLAN[A-Z0-9_]*)=m$' "$kconfig" | head -n 1) || true
        [ -z "$netblk" ] || die "--spec: '# modules: state' with a block or network driver as a module ($netblk): the disk and the network come up before the state does"
    fi
    if [ -n "$modules" ]; then
        for tool in modinfo depmod openssl; do
            command -v "$tool" >/dev/null 2>&1 || lacks "$tool (kmod, openssl: modules are signed and indexed)"
        done
        fwextra=$globs
    elif [ -n "$globs" ]; then
        # shellcheck disable=SC2116,SC2086 # (the echo joins the lines of a list; globbing is off)
        case " $(echo $globs) " in *" all "*) die "--spec: firmware: [all] is for a kernel with modules (os/examples/all.yaml)" ;; esac
        # (The tarball is 640 MB, read once per new list of files: what it gave is kept.)
        if [ "$(cat "$fwdir/.kith-globs" 2>/dev/null)" != "$globs" ]; then
            # shellcheck disable=SC2116,SC2086 # (as above: the echo joins the list)
            echo "build.sh: firmware from linux-firmware $firmware_date: $(echo $globs)" >&2
            sh "$root/os/fetch.sh" "$firmware_url" "$firmware_sha256" "$cache/linux-firmware-$firmware_date.tar.xz"
            [ ! -d "$fwdir" ] || find "$fwdir" -delete
            mkdir -p "$fwdir"
            # The files the globs name, and the links of linux-firmware's WHENCE that they name
            # (most of nvidia/gp106 is links) with what those point at: os/firmware.sh, which
            # dies, naming why, for a glob that names nothing, a link out of the tree or a cycle.
            # shellcheck disable=SC2086 # (one argument for each glob; globbing is off)
            sh "$root/os/firmware.sh" "$cache/linux-firmware-$firmware_date.tar.xz" "$fwdir" $globs ||
                die "--spec: os/firmware.sh's line above says what linux-firmware $firmware_date lacks or why a link is refused"
            echo "$globs" >"$fwdir/.kith-globs"
        fi
        # (Files and links, as the kernel's firmware list: a link is a name a driver asks for.)
        firmware=$(cd "$fwdir" && find . \( -type f -o -type l \) ! -name '.*' | sed 's|^\./||' | LC_ALL=C sort | tr '\n' ' ')
        firmware=${firmware% }
        # Built in: no modules and no initramfs, so a driver finds its firmware in the
        # kernel when it starts, before any root is mounted. (A path relative to the
        # kernel's tree, so the builder's home is not in /proc/config.gz.)
        printf '# --spec: firmware, linux-firmware %s\nCONFIG_EXTRA_FIRMWARE="%s"\nCONFIG_EXTRA_FIRMWARE_DIR="kith-firmware"\n' \
            "$firmware_date" "$firmware" >>"$kconfig"
    fi
    set +f
fi

# The kernel: built once per (version, settings, firmware, compiler). The key reads the
# config's settings, '# CONFIG_X is not set' among them, not its other comments or blank lines
# (a comment edit must not rebuild a kernel: 2.6 GB of tree and an hour). The firmware is
# in it by its hash and its CONFIG_EXTRA_FIRMWARE line.
compiler=$(gcc --version | head -n 1)
key=$({ echo "$kernel_version $kernel_sha256 $compiler"; [ -z "$firmware" ] || echo "$firmware_sha256"; [ -z "$modules" ] || [ -n "$mstate" ] || echo "nvidia $nvidia_sha256 no-peermem"; sed -e '/^# CONFIG_.* is not set$/b' -e '/^[[:space:]]*\(#\|$\)/d' "$kconfig"; } | sha256sum | cut -c 1-16)
kernel=$cache/kernel-$key/vmlinuz
mods=$cache/kernel-$key/mods
if ! [ -r "$kernel" ]; then
    echo "build.sh: building the kernel ($kernel_version): this takes a while, once" >&2
    sh "$root/os/fetch.sh" "$kernel_url" "$kernel_sha256" "$cache/linux-$kernel_version.tar.xz"
    [ -z "$modules" ] || [ -n "$mstate" ] || sh "$root/os/fetch.sh" "$nvidia_url" "$nvidia_sha256" "$cache/nvidia-open-$nvidia_version.tar.gz"
    tree=$cache/kernel-$key/src
    # (A build that was cut short goes on from its tree, which has the mark of a config
    # made; a tree without it is begun again. The modules of an earlier key are not kept.)
    fresh=''
    if ! [ -e "$tree/.kith-config" ]; then
        [ ! -d "$tree" ] || find "$tree" -delete
        mkdir -p "$tree"
        tar -xJf "$cache/linux-$kernel_version.tar.xz" -C "$tree" --strip-components=1
        fresh=1
    fi
    [ ! -d "$mods" ] || find "$mods" -delete
    [ ! -d "$mods.part" ] || find "$mods.part" -delete
    (
        cd "$tree" || exit 1
        export KBUILD_BUILD_TIMESTAMP='Thu Jan  1 00:00:00 UTC 1970' KBUILD_BUILD_USER=kith KBUILD_BUILD_HOST=kith
        if [ -n "$fresh" ]; then
            make -s x86_64_defconfig
            [ -z "$firmware" ] || cp -r "$fwdir" kith-firmware
            scripts/kconfig/merge_config.sh -m .config "$kconfig" >/dev/null
            make -s olddefconfig
            # What the config asks for and the kernel does not have would be dropped in silence.
            grep '^CONFIG_' "$kconfig" | while read -r wanted; do
                grep -qxF "$wanted" .config || { echo "build.sh: the kernel did not take $wanted" >&2; exit 1; }
            done
            : >.kith-config
        fi
        # A tree that was cut short may still hold the key of that run (a SIGKILL or a power
        # cut gives the trap no turn): gone, the kernel makes a fresh one and builds its
        # public half in, and the modules are signed with that.
        [ ! -d certs ] || find certs -name 'signing_key*' -delete
        nice -n 10 make -s -j"${KITH_OS_JOBS:-$(nproc)}" bzImage ${modules:+modules}
        cp arch/x86/boot/bzImage ../vmlinuz.part
        cp .config ../config
        if [ -n "$modules" ]; then
            # Signed as they are installed, with the key this build made (certs/signing_key.pem),
            # whose public half is in the kernel (certs/signing_key.x509). Stripped, so that
            # what goes into the root is the code; /lib/modules/VER/{build,source} would
            # name this tree, which goes.
            make -s modules_install INSTALL_MOD_PATH="$mods.part" INSTALL_MOD_STRIP=1
            rel=$(make -s kernelrelease)
            m=$mods.part/lib/modules/$rel
            rm -f "$m/build" "$m/source"
            # NVIDIA's open modules, out of tree against this tree (nvidia, nvidia-modeset,
            # nvidia-uvm, nvidia-drm; peermem is not built), installed the same way: signed with
            # the same key, stripped, into extra/, and depmod runs again so modules.alias and
            # modules.dep have them. The source is the pinned tarball, in a folder of its own.
            # (Not for modules on state: a feature's own drivers, which name theirs.)
            if [ -z "$mstate" ]; then
            nv=$cache/kernel-$key/nvidia
            [ ! -d "$nv" ] || find "$nv" -delete
            mkdir -p "$nv"
            tar -xzf "$cache/nvidia-open-$nvidia_version.tar.gz" -C "$nv" --strip-components=1
            nice -n 10 make -s -C "$nv" SYSSRC="$tree" SYSOUT="$tree" -j"${KITH_OS_JOBS:-$(nproc)}" modules
            make -s -C "$nv" SYSSRC="$tree" SYSOUT="$tree" modules_install INSTALL_MOD_PATH="$mods.part" INSTALL_MOD_STRIP=1 INSTALL_MOD_DIR=extra
            find "$nv" -delete
            # (nvidia-peermem is built where the kernel has InfiniBand: not wanted, and no card's
            # alias loads it. Gone, and the index made again without it.)
            rm -f "$m/extra/nvidia-peermem.ko"
            depmod -b "$mods.part" -a "$rel"
            for f in nvidia nvidia-modeset nvidia-uvm nvidia-drm; do
                [ -s "$m/extra/$f.ko" ] || { echo "build.sh: NVIDIA's $f.ko is not in lib/modules/$rel/extra" >&2; exit 1; }
            done
            ! grep -q peermem "$m/modules.dep" || { echo "build.sh: modules.dep still names nvidia-peermem" >&2; exit 1; }
            grep -q '^alias pci:v000010DE.* nvidia$' "$m/modules.alias" || { echo "build.sh: modules.alias has no alias of an NVIDIA card for nvidia" >&2; exit 1; }
            fi
            for f in modules.dep modules.alias modules.symbols modules.builtin modules.builtin.modinfo modules.order; do
                [ -s "$m/$f" ] || { echo "build.sh: modules_install left no $f in lib/modules/$rel" >&2; exit 1; }
            done
            # Every module carries a signature, and the signer is the key built into the kernel.
            find "$m" -name '*.ko' | while read -r f; do
                tail -c 28 "$f" | grep -aq '^~Module signature appended~$' || { echo "build.sh: $f is not signed" >&2; exit 1; }
            done
            n=$(find "$m" -name '*.ko' | wc -l)
            # (A feature's modules on state are its few drivers, any of which shows the signer.)
            least=100 sample=amdgpu.ko
            [ -z "$mstate" ] || least=0 sample='*.ko'
            [ "$n" -gt "$least" ] || { echo "build.sh: only $n modules built: the config did not give the drivers" >&2; exit 1; }
            sample=$(find "$m" -name "$sample" | LC_ALL=C sort | head -n 1)
            [ -n "$sample" ] || { echo "build.sh: no amdgpu.ko among the modules" >&2; exit 1; }
            # (kmod shows the signer's serial or its key id, by version: either names the cert.)
            hexid() { tr -d ': \n' | tr 'a-f' 'A-F' | sed 's/^0*//'; }
            have=$(modinfo -F sig_key "$sample" | hexid)
            serial=$(openssl x509 -inform DER -in certs/signing_key.x509 -noout -serial | sed 's/^serial=//' | hexid)
            ski=$(openssl x509 -inform DER -in certs/signing_key.x509 -noout -ext subjectKeyIdentifier | sed -n 2p | hexid)
            # shellcheck disable=SC2015 # (C only reports and exits)
            [ -n "$have" ] && [ -n "$(modinfo -F signer "$sample")" ] || { echo "build.sh: amdgpu.ko has no signer: $(modinfo "$sample" | tail -n 5)" >&2; exit 1; }
            [ "$have" = "$serial" ] || [ "$have" = "$ski" ] ||
                { echo "build.sh: amdgpu.ko is signed by $have, which is not the kernel's key (serial $serial, id $ski)" >&2; exit 1; }
            [ -n "$mstate" ] || for f in nvidia nvidia-modeset nvidia-uvm nvidia-drm; do
                [ "$(modinfo -F sig_key "$m/extra/$f.ko" | hexid)" = "$have" ] ||
                    { echo "build.sh: $f.ko is not signed by the key amdgpu.ko is" >&2; exit 1; }
            done
            echo "build.sh: $n modules, signed by $(modinfo -F signer "$sample") ($have)"
            # The key is not kept: not in the tree, not in what is installed.
            rm -f certs/signing_key.pem
            [ -z "$(find . -name 'signing_key*' ! -name 'signing_key.x509' ! -name 'signing_key.x509.d')$(find certs "$mods.part" -name '*.pem')" ] ||
                { echo "build.sh: a private key is left in the build" >&2; exit 1; }
            ! grep -rlaE -e '-----BEGIN [A-Z ]*PRIVATE KEY' "$mods.part" || { echo "build.sh: a private key is in the modules" >&2; exit 1; }
        fi
    ) >&2
    [ -z "$modules" ] || mv "$mods.part" "$mods"
    # (The tree is 2.6 GB; the kernel is what is kept.)
    find "$tree" -delete
    mv "$cache/kernel-$key/vmlinuz.part" "$kernel"
fi
# This key's kernel is touched by the use, and the others no build has used for
# KITH_OS_KERNEL_DAYS (30) go (os/prune.sh): a kernel per config would fill the cache.
sh "$root/os/prune.sh" "$cache" "$key" || echo "build.sh: could not prune the kernel cache" >&2
# What the kernel was built with, not what was asked of it: the merge fragments never show an
# option that is off, and a defconfig may give one on of its own. A key and an HID device
# node for it in every build; /dev/uhid (which lets root make an input device out of nothing)
# in none that ships: that build must say '# CONFIG_UHID is not set', so a missing line (an
# option the tree does not know) fails too. Only the uhid-test spec has CONFIG_UHID=y.
built=$cache/kernel-$key/config
[ -r "$built" ] || die "no .config kept for the kernel ($built)"
for want_on in CONFIG_HIDRAW=y CONFIG_USB_HID=y; do
    grep -qxF "$want_on" "$built" || die "the kernel's .config has no $want_on"
done
if [ -n "$with_qemu" ]; then
    for want_on in CONFIG_KVM=y CONFIG_KVM_INTEL=y CONFIG_KVM_AMD=y; do
        grep -qxF "$want_on" "$built" || die "vms: the kernel's .config has no $want_on"
    done
fi
if [ -n "$spec" ] && printf '%s\n' "$features" | grep -qx uhid-test; then
    grep -qxF 'CONFIG_UHID=y' "$built" || die "the uhid-test kernel's .config has no CONFIG_UHID=y"
else
    grep -qxF '# CONFIG_UHID is not set' "$built" ||
        die "a shipped kernel's .config must say '# CONFIG_UHID is not set' (only --spec with the feature uhid-test has /dev/uhid): $(grep 'CONFIG_UHID' "$built" || echo 'no CONFIG_UHID line')"
fi
# No kexec (a privileged workload could load an unsigned kernel past verity and the slots), and
# the kernel locked down at integrity: a missing line (an option the tree does not know) fails too.
grep -qxF '# CONFIG_KEXEC is not set' "$built" ||
    die "the kernel's .config must say '# CONFIG_KEXEC is not set': $(grep '^CONFIG_KEXEC=' "$built" || echo 'no CONFIG_KEXEC line')"
grep -qxF '# CONFIG_KEXEC_FILE is not set' "$built" ||
    die "the kernel's .config must say '# CONFIG_KEXEC_FILE is not set': $(grep '^CONFIG_KEXEC_FILE=' "$built" || echo 'no CONFIG_KEXEC_FILE line')"
for want_on in CONFIG_SECURITY_LOCKDOWN_LSM=y CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY=y; do
    grep -qxF "$want_on" "$built" || die "the kernel's .config has no $want_on (kernel lockdown at integrity)"
done
# (Modules on state that name no firmware: linux-firmware's 640 MB is not fetched for them.)
mfw=$modules
if [ -n "$mstate" ]; then
    [ -n "$({ find "$mods/lib/modules" -name '*.ko' -exec modinfo -F firmware {} + ; echo "$fwextra"; } | tr -d ' \n')" ] || mfw=''
fi
if [ -n "$mfw" ]; then
    # What the modules ask for, from linux-firmware: the whole of it for `all`, and the files
    # named in the spec. The list is kept; the tarball (640 MB) is read once, into a tree.
    fwall=$cache/firmware-$firmware_date-all
    if ! [ -e "$fwall/.kith-done" ]; then
        echo "build.sh: linux-firmware $firmware_date, all of it" >&2
        sh "$root/os/fetch.sh" "$firmware_url" "$firmware_sha256" "$cache/linux-firmware-$firmware_date.tar.xz"
        [ ! -d "$fwall" ] || find "$fwall" -delete
        mkdir -p "$fwall"
        tar -xJf "$cache/linux-firmware-$firmware_date.tar.xz" -C "$fwall" --strip-components=1
        : >"$fwall/.kith-done"
    fi
    # The links linux-firmware's WHENCE lists (a driver asks for iwlwifi-cc-a0-77.ucode, the
    # file is intel/iwlwifi/iwlwifi-cc-a0-77.ucode): made as its own copy-firmware.sh does.
    # Recheck caches marked by the old loop, which did not validate link directories.
    if ! [ -e "$fwall/.kith-links-v2" ]; then
        sh "$root/os/firmware.sh" --all "$fwall" || die "cannot lay out all firmware links"
        : >"$fwall/.kith-links-v2"
    fi
    # NVIDIA's GSP firmware, the two files the modules load as nvidia/VERSION/gsp_*.bin: from the
    # release's .run (423 MB, a shell header and a zstd tar behind it, the line it starts at in
    # `skip=`), of which only they are kept. The .run is the file pinned above.
    nvfw=$cache/nvidia-firmware-$nvidia_version
    if [ -z "$mstate" ] && ! [ -e "$nvfw/.kith-done" ]; then
        echo "build.sh: NVIDIA $nvidia_version's GSP firmware" >&2
        sh "$root/os/fetch.sh" "$nvidia_run_url" "$nvidia_run_sha256" "$cache/nvidia-$nvidia_version.run"
        skip=$(sed -n '2,20s/^skip=\([0-9][0-9]*\)$/\1/p' "$cache/nvidia-$nvidia_version.run")
        [ -n "$skip" ] || die "the .run of NVIDIA $nvidia_version has no skip= line"
        [ ! -d "$nvfw" ] || find "$nvfw" -delete
        mkdir -p "$nvfw"
        # (A pipe: a failed zstd leaves tar a short stream, which it fails on; and the files are checked.)
        tail -n "+$skip" "$cache/nvidia-$nvidia_version.run" | zstd -dcq | tar -x -C "$nvfw" --wildcards 'firmware/gsp_*.bin'
        for f in gsp_ga10x gsp_tu10x; do
            [ -s "$nvfw/firmware/$f.bin" ] || die "the .run of NVIDIA $nvidia_version has no firmware/$f.bin"
        done
        # (The .run is 423 MB and is not read again.)
        find "$cache/nvidia-$nvidia_version.run" -delete
        : >"$nvfw/.kith-done"
    fi
    # (The tag is the layout of the list: a list made before the links was another.)
    fwlist=$cache/kernel-$key/firmware-$(printf 'links2\n%s\n%s\n' "$firmware_sha256" "$fwextra" | sha256sum | cut -c 1-16).list
    if ! [ -s "$fwlist" ]; then
        set -f
        # shellcheck disable=SC2116,SC2086 # (the echo joins the lines of a list; globbing is off)
        case " $(echo $fwextra) " in
        # (Every file and every link, a link to a directory too: not what is under one.)
        *" all "*) (cd "$fwall" && find . \( -type f -o -type l \) ! -name '.kith-*' | sed 's|^\./||' | LC_ALL=C sort) >"$fwlist.part" ;;
        *)
            # (A module names the files it may load; the ones linux-firmware has are kept.)
            { find "$mods/lib/modules" -name '*.ko' -exec modinfo -F firmware {} + ; echo "$fwextra"; } |
                tr ' ' '\n' | LC_ALL=C sort -u >"$fwlist.named"
            (
                cd "$fwall" || exit 1
                set +f
                while read -r name; do
                    case $name in '' | /* | *..*) continue ;; esac
                    # shellcheck disable=SC2086 # (a list of names, split on purpose; globbing is off)
                    # (A link is kept with the file it points to.)
                    for f in $name; do
                        [ -f "$f" ] || continue
                        echo "$f"
                        [ -h "$f" ] || continue
                        # (A link that leaves the tree stops the build, as the one made above is not made.)
                        target_path=$(realpath --relative-to=. "$f")
                        case $target_path in .. | ../* | /*) die "a link out of linux-firmware's tree: $f -> $target_path" ;; esac
                        echo "$target_path"
                    done
                done <"$fwlist.named" >"$fwlist.kept"
                LC_ALL=C sort -u "$fwlist.kept"
                find "$fwlist.kept" -delete
            ) >"$fwlist.part"
            echo "build.sh: the $(wc -l <"$fwlist.named") names the modules ask for are $(wc -l <"$fwlist.part") files and links in linux-firmware" >&2
            find "$fwlist.named" -delete
            ;;
        esac
        set +f
        [ -s "$fwlist.part" ] || die "no firmware for the modules"
        mv "$fwlist.part" "$fwlist"
    fi
fi
