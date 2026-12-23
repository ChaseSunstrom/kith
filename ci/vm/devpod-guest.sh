#!/bin/bash
# The first process of the VM that ci/vm.sh --test devpod starts from a development pod: it mounts what
# kithd needs, starts kithd in agent mode and one container under it (ci/vm/nested-job.json), and says
# on the console what that wrote. When it ends the kernel stops the machine (panic=-1), and the Job.
export PATH=/bin
if [ "$1" != moved ]; then
    # (Off the initramfs: a container's root is made with pivot_root, which cannot leave that one.)
    mkdir -p /dev /proc /new
    mount -t devtmpfs devtmpfs /dev
    exec </dev/console >/dev/console 2>&1
    mount -t proc proc /proc
    mount -t tmpfs -o mode=0755 tmpfs /new
    cp -a /bin /lib /lib64 /usr /seed /init /inner-job.json /new/ 2>/dev/null
    mkdir -p /new/dev /new/proc /new/sys /new/run /new/tmp /new/state
    exec switch_root /new /init moved
fi
mount -t sysfs sysfs /sys
mkdir -p /dev/pts /dev/shm
mount -t devpts -o gid=5,mode=620,ptmxmode=666 devpts /dev/pts
mount -t tmpfs -o mode=1777 tmpfs /dev/shm
mount -t tmpfs -o mode=0755 tmpfs /run
mount -t tmpfs -o mode=1777 tmpfs /tmp
mount -t cgroup2 cgroup2 /sys/fs/cgroup
mkdir -p /state/runtime && cp -a /seed/runtime/. /state/runtime/
kithd --state /state --socket /run/kithd.sock --registry-port 0 >/state/kithd.log 2>&1 &
got='kithd did not serve'
for _ in {1..60}; do [ -S /run/kithd.sock ] && break; sleep 1; done
if [ -S /run/kithd.sock ]; then
    got=$(kith --socket /run/kithd.sock apply -f /inner-job.json 2>&1)
    for _ in {1..90}; do
        said=$(kith --socket /run/kithd.sock logs Job/inner 2>&1)
        case $said in *'nested: '*) got=$said; break ;; esac
        sleep 1
    done
fi
while IFS= read -r line; do echo "container-test: $line"; done <<<"$got"
case $got in *'nested: '*) ;; *) while IFS= read -r line; do echo "container-test: kithd: $line"; done </state/kithd.log ;; esac
# (The serial port is slower than the end of the machine.)
sleep 1
