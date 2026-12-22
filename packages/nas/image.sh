#!/bin/sh
# kith-build runs this in Alpine with the image root mounted at /out.
set -eu
# The builder needs no chroot. Supply just the busybox links _serve.sh uses.
apk --root /out --initdb --no-cache --no-scripts --keys-dir /etc/apk/keys \
    --repositories-file /etc/apk/repositories add \
    alpine-baselayout-data busybox samba-server samba-common-tools nss_wrapper
mkdir -p /out/share /out/run /out/tmp /out/proc /out/sys /out/dev
chmod 1777 /out/tmp
for name in sh cat cp mkdir; do
    ln -sf busybox "/out/bin/$name"
done
test -x /out/bin/sh
test -x /out/usr/sbin/smbd
test -x /out/usr/bin/smbpasswd
test -f /out/usr/lib/libnss_wrapper.so
test -s /out/etc/passwd
test -s /out/etc/group
