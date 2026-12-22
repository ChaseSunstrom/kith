#!/usr/bin/env python3
"""Boot kithd twice as PID 1. One card, a persistent state disk and a new DHCP lease."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time


def image(work):
    sp.run(["cargo", "build", "-q", "-p", "kithd"], check=True)
    binary = Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug/kithd"
    fs = work / "initramfs"
    fs.mkdir()
    for directory in ["proc", "dev", "sys", "run", "var/lib/kith", "tmp", "etc"]:
        (fs / directory).mkdir(parents=True)
    shutil.copy(binary, fs / "init")
    for lib in re.findall(r"(/\S+) (?:=>|\(0x)", sp.check_output(["ldd", binary], text=True)):
        dest = fs / lib[1:]
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(lib, dest)
    paths = [str(path.relative_to(fs)) for path in sorted(fs.rglob("*"))]
    with (work / "boot").open("wb") as out:
        sp.run(["cpio", "-o", "-0", "-H", "newc", "--quiet", "--owner=0:0"],
               cwd=fs, input=("\0".join(paths) + "\0").encode(), stdout=out, check=True)
    with (work / "disk").open("wb") as disk:
        disk.truncate(72 << 20)
    sp.run(["sfdisk", "--quiet", "disk"], input=b'label: gpt\nstart=2048,size=131072,name="state"\n',
           cwd=work, check=True, stdout=sp.DEVNULL)
    sp.run(["mkfs.ext4", "-q", "-F", "-b", "4096", "-E", "offset=1048576", "disk", "16384"],
           cwd=work, check=True)


def boot(kernel, work, slot):
    # Use a documentation-only subnet inside QEMU's disconnected user network.
    network = ipaddress.IPv4Network("192.0.2.0/24")
    address = network[slot]
    monitor = work / "monitor"
    monitor.unlink(missing_ok=True)
    command = ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-smp", "2", "-m", "768",
               "-display", "none", "-serial", "stdio", "-monitor", "unix:monitor,server=on,wait=off",
               "-no-reboot", "-drive", "file=disk,format=raw,if=virtio",
               "-nic", f"user,model=virtio-net-pci,restrict=on,net={network},dhcpstart={address}",
               "-kernel", kernel, "-initrd", "boot", "-append",
               "console=ttyS0 quiet panic=-1 kith.grow=off rdinit=/init -- --listen 0.0.0.0:7443 --name lease-test"]
    log = work / "serial"
    with log.open("wb") as out, sp.Popen(command, cwd=work, stdin=sp.DEVNULL, stdout=out, stderr=out) as vm:
        try:
            until = time.monotonic() + 90
            while b"serving other nodes on " not in log.read_bytes():
                if vm.poll() is not None or time.monotonic() > until:
                    sys.exit("guest did not serve")
                time.sleep(0.2)
            time.sleep(6)
            with socket.socket(socket.AF_UNIX) as stream:
                stream.settimeout(5)
                stream.connect(str(monitor))
                stream.recv(4096)
                stream.sendall(b"sendkey ctrl-alt-delete\n")
                time.sleep(0.5)
            vm.wait(timeout=60)
        finally:
            if vm.poll() is None:
                vm.kill()
    for marker in [b"state on /dev/vda1", b"by DHCP", b"reboot: Restarting system"]:
        if marker not in log.read_bytes():
            sys.exit(f"guest did not report {marker.decode()}")
    with (work / "disk").open("rb") as disk, (work / "state").open("wb") as state:
        disk.seek(1 << 20)
        state.write(disk.read(64 << 20))
    published = sp.check_output(["debugfs", "-R", "cat /published-lease.json", "state"],
                                cwd=work, stderr=sp.DEVNULL)
    if not published:
        sys.exit("guest did not record an advertised lease")
    record = json.loads(published)
    if record["address"] != f"{address}:7443":
        sys.exit("advertised lease did not follow the card")
    return record["certificate"], record["mac"]


def main():
    kernel = Path(sys.argv[1] if len(sys.argv) > 1 else "target/os/vmlinuz").resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="lease-") as directory:
        work = Path(directory)
        image(work)
        if boot(kernel, work, 15) != boot(kernel, work, 16):
            sys.exit("the second boot used a different card or node")
    print("PID 1 advertised the moved lease on the same card and node after a restart")


if __name__ == "__main__":
    main()
