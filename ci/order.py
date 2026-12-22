#!/usr/bin/env python3
"""crates/kithd/kithd.order: the functions kithd runs from its start, through what a node
does in its first minute, until it has idled a while, in the order it first runs each.
kithd's build links them next to each other in that order (crates/kithd/build.rs says why).

The first minute, asked of the traced kithd on 127.0.0.1 and nowhere else: a TLS request
on its node listener, a join token, an apply of a ConfigMap, a small Workload, a DNSZone
and a DNSRecord (each a write through Raft: it listens as a node, a cluster of one), and
a DNS query it answers from them. What is not traced, and so is linked wherever the
compiler put it: what kithd does only as the first process of kith OS (mounts, the
network's answer, the state partition), which needs root and a machine of its own; a
container's start (it forks, and this tracer follows threads); and an image pulled (it
needs a registry).

    python3 ci/order.py           build kithd (ci/musl.sh), trace twice, write the union
    python3 ci/order.py --check   how many of the file's names the built kithd still has, and
                                  has together where its code starts: exit 1 under 95 in 100
                                  of the names, or four fifths of those together
    python3 ci/order.py --stale   trace twice and write nothing: exit 1 when more than a few
                                  functions that ran in both traces are missing (code written since
                                  that runs at start or idle: write the file again)
    python3 ci/order.py --self-test   what a name keeps through an ordinary change

How: a breakpoint on the first byte of every function (the linker's map says where each
is: the binary is stripped), taken off the first time it is hit. Each function stops kithd
once, so it runs at nearly its own speed, and every one that runs is seen, the ones that
run once at start too (a sampling profiler misses most of those). x86_64 Linux only.

The order is of one compiler (rust-toolchain.toml names it): another gives a tenth of the
functions other names, so run this again after changing it there.

Run it again when idle memory (ci/budgets.py) has crept up or the check fails: code written
since is not in the file, and lands wherever the compiler put it (a function kithd runs at
start that is left there keeps the 64 kB around it in memory). A pattern that names nothing
any more orders nothing, so an old file is never wrong, only less use.
"""
import argparse
import ctypes
import glob
import json
import os
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ORDER = os.path.join(ROOT, "crates/kithd/kithd.order")
# After its first minute: long enough for what it does every second, every 5 and every 10.
IDLE = 12
# The longest any one thing asked of the traced kithd may take (it runs slower, traced).
LIMIT = 120
# How many functions may run that kithd.order does not name before --stale fails. Four traces
# of one build named none (of 5206 to 5209 that ran); the 43 that one change added without a
# new trace cost 2 MB of idle memory.
# (RAISED to 96 while feature trains land: each lane adds functions no other lane's order names.
# T-0269's size pass writes a fresh kithd.order and brings it back to 8.)
STALE = 96
# What the order must name, or the traced run did not do what it says: the TLS handshake a
# node listener makes, the answer to a DNS query, and a write through Raft.
MUST = {"a TLS handshake": "6rustls6server", "a DNS answer": "8kith_dns6answer","a write through Raft": "12client_write"}
# What a line of the file is made of: it is written into the linker's script as it is.
PATTERN = r"[\w.$*]+"
TRACEME, CONT, GETREGS, SETREGS, SETOPTIONS = 0, 7, 12, 13, 0x4200
TRACECLONE, EXITKILL, WALL = 0x8, 0x100000, 0x40000000
REGISTERS = "r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs"


class Registers(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in REGISTERS.split()]


def built():
    """The kithd ci/musl.sh builds, and the linker's map of it."""
    # (Without KITHD_FEATURES: a test build of kithd is in another folder, and not the one weighed.)
    made = subprocess.run(["sh", os.path.join(ROOT, "ci/musl.sh")], check=True, stdout=subprocess.PIPE, text=True,
                          env={k: v for k, v in os.environ.items() if k != "KITHD_FEATURES"})
    release = made.stdout.strip()
    # (Wherever under it cargo keeps what a build script writes: that has moved before.)
    maps = glob.glob(os.path.join(release, "**/kithd.map"), recursive=True)
    if not maps:
        compiler = subprocess.run(["rustc", "-V"], stdout=subprocess.PIPE, text=True).stdout.strip()
        scripts = glob.glob(os.path.join(release, "**/no-unwind.ld"), recursive=True)
        sys.exit(
            f"no kithd.map under {release} ({compiler}): kithd's build wrote its linker script to {scripts or 'nowhere'}"
            " and no map beside it, so it found no lld in this toolchain and linked kithd in the compiler's order"
        )
    return os.path.join(release, "kithd"), max(maps, key=os.path.getmtime)


def functions(map_file):
    """Address -> the names there, for every symbol the map puts in .text."""
    line = re.compile(r"\s*([0-9a-f]+)\s+[0-9a-f]+\s+[0-9a-f]+\s+\d+ ( *)(.*)$")
    found, section = {}, ""
    with open(map_file) as rows:
        for row in rows:
            row = line.match(row)
            if not row:
                continue
            address, indent, name = int(row[1], 16), len(row[2]), row[3]
            if indent == 0:
                section = name
            elif indent >= 16 and section == ".text":
                found.setdefault(address, []).append(name)
    return found


# LLVM's machine outliner gives the shared instruction sequences numbers in
# discovery order. A source edit can renumber even the unchanged ones.
OUTLINE = re.compile(r"OUTLINED_FUNCTION_[0-9]+")
OUTLINE_PATTERN = "OUTLINED_FUNCTION_*"


def outline_placement(known, quarter):
    """Count every outlined block in the first quarter, and every block in the link."""
    addresses = [addr for addr, names in known.items() if any(OUTLINE.fullmatch(n) for n in names)]
    return sum(addr < quarter for addr in addresses), len(addresses)


def loose(name):
    """A function's name as the pattern of its section (`*`: any letters), without what an
    ordinary change gives another value: what Rust writes before each crate's name (made
    from the crate's version, its dependencies' and the compiler's), the number of an impl
    in its module (one more for every impl written above it), and the number the compiler
    ends a copy of a function with. The file holds these patterns, and the build pastes them."""
    if OUTLINE.fullmatch(name):
        return OUTLINE_PATTERN
    if name.startswith("_R"):
        name = re.sub(r"Cs[0-9A-Za-z]+_", "Cs*_", name)
        name = re.sub(r"(?<=[MX])(s[0-9A-Za-z]*_)?(?=N[a-z]|Cs)", "*", name)
    return re.sub(r"\.\d+$", ".*", name)


def free_port():
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        return free.getsockname()[1]


def first_minute(kithd, tmp, serving, node, dns):
    """What a node does in its first minute, asked of the kithd at `serving` (its node
    listener and its DNS on 127.0.0.1 at the ports `node` and `dns`). Raises if any fails."""
    deadline = time.time() + LIMIT
    while not os.path.exists(serving):
        if time.time() > deadline:
            raise TimeoutError("kithd did not serve")
        time.sleep(0.05)

    def kith(*arguments):
        argv = [os.path.join(os.path.dirname(kithd), "kith"), "--socket", serving, *arguments]
        return subprocess.run(argv, check=True, capture_output=True, text=True, timeout=LIMIT).stdout

    def apply(name, kind, spec):
        path = os.path.join(tmp, name + ".json")
        with open(path, "w") as file:
            json.dump({"apiVersion": "kith.dev/v1", "kind": kind, "metadata": {"name": name}, "spec": spec}, file)
        kith("apply", "-f", path)

    # A TLS request on the node listener, as a node that joins makes first (with no
    # certificate of the cluster's: the handshake is kithd's whoever asks, the answer not).
    anyone = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    anyone.check_hostname, anyone.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", node), timeout=LIMIT) as plain, anyone.wrap_socket(plain) as tls:
        tls.sendall(b"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        try:
            tls.recv(512)
        except (ssl.SSLError, OSError):
            pass  # (Ended by kithd for want of a certificate: the handshake was made.)
    kith("node", "token")
    apply("first", "ConfigMap", {"data": {"k": "v"}})
    # (No replica: a container's start is not traced, see above.)
    container = {"name": "main", "image": "local.test/first:1"}
    apply("first", "Workload", {"replicas": 0, "template": {"containers": [container]}})
    apply("home", "DNSZone", {"domain": "home.example"})
    apply("nas", "DNSRecord", {"zone": "home", "name": "nas", "type": "A", "values": ["192.0.2.20"]})
    labels = b"".join(bytes([len(part)]) + part.encode() for part in "nas.home.example".split("."))
    query = struct.pack(">HHHHHH", 0x5151, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(0.5)
        while True:
            udp.sendto(query, ("127.0.0.1", dns))
            try:
                if socket.inet_aton("192.0.2.20") in udp.recv(512):
                    return
            except TimeoutError:
                pass
            if time.time() > deadline:
                raise TimeoutError("kithd did not answer the DNS query with the record")


def traced(kithd, functions):
    """Run kithd through its start, a node's first minute and a while idle; the names of
    the functions it ran, first run first."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long
    port, node, dns = str(free_port()), free_port(), free_port()
    with tempfile.TemporaryDirectory() as tmp:
        serving = os.path.join(tmp, "kithd.sock")
        # (Its own registry port: on the usual one, taken by another kithd, it would run
        # the code that says so, not the code that serves.)
        arguments = [kithd, "--state", os.path.join(tmp, "state"), "--socket", serving, "--registry-port", port]
        arguments += ["--name", "first", "--listen", f"127.0.0.1:{node}", "--dns", f"127.0.0.1:{dns}"]
        pid = os.fork()
        if pid == 0:
            try:
                libc.ptrace(TRACEME, 0, None, None)
                os.dup2(os.open(os.devnull, os.O_WRONLY), 2)
                # (With no KITH_ variable of the shell this runs in: each is an argument of kithd's.)
                os.execve(kithd, arguments, {name: value for name, value in os.environ.items() if not name.startswith("KITH_")})
            finally:
                os._exit(127)
        os.waitpid(pid, 0)  # (Stopped at its first instruction.)
        libc.ptrace(SETOPTIONS, pid, None, TRACECLONE | EXITKILL)
        with open(f"/proc/{pid}/maps") as maps:
            base = int(next(row for row in maps if row.rstrip().endswith(kithd)).split("-")[0], 16)
        memory = os.open(f"/proc/{pid}/mem", os.O_RDWR)
        planted = {base + address: os.pread(memory, 1, base + address) for address in functions}
        for address in planted:
            os.pwrite(memory, b"\xcc", address)
        order, seen, until, started = [], set(), None, time.time()
        libc.ptrace(CONT, pid, None, None)
        # The first minute is asked by a process of its own (its `kith`s are its children,
        # not this loop's to wait for); idling is counted from when it is done.
        asking = os.fork()
        if asking == 0:
            try:
                first_minute(kithd, tmp, serving, node, dns)
                os._exit(0)
            except BaseException as failed:  # noqa: BLE001 (whatever it is, said and counted)
                said = getattr(failed, "stderr", "") or ""
                print(f"order.py: the first minute: {failed!r} {said.strip()}", file=sys.stderr)
                os._exit(1)
        while True:
            who, status = os.waitpid(-1, os.WNOHANG | WALL)
            if who == 0:
                if until and time.time() > until:
                    break
                if until is None and time.time() > started + 2 * LIMIT:
                    sys.exit(f"kithd did not get through its first minute in {2 * LIMIT} s")  # (It is killed as this ends.)
                time.sleep(0.001)
                continue
            if who == asking:
                if status != 0:
                    sys.exit("kithd was not asked all a node's first minute asks: nothing written")
                until = time.time() + IDLE
                continue
            if not os.WIFSTOPPED(status):
                if who == pid:
                    sys.exit("kithd ended while it was traced")
                continue
            stopped, deliver = os.WSTOPSIG(status), 0
            if stopped == signal.SIGTRAP and status >> 16 == 0:
                registers = Registers()
                libc.ptrace(GETREGS, who, None, ctypes.byref(registers))
                at = registers.rip - 1
                if at in planted:
                    if at not in seen:
                        seen.add(at)
                        order += functions[at - base]
                        os.pwrite(memory, planted[at], at)
                    # (Hit by two threads at once, the second finds it already taken off.)
                    registers.rip = at
                    libc.ptrace(SETREGS, who, None, ctypes.byref(registers))
            elif stopped not in (signal.SIGTRAP, signal.SIGSTOP):  # (Those: a new thread's first stop.)
                deliver = stopped
            libc.ptrace(CONT, who, None, deliver)
        os.kill(pid, signal.SIGKILL)
        try:
            while True:  # (Every thread of it: the first is not gone before the others are.)
                os.waitpid(-1, WALL)
        except ChildProcessError:
            pass
        os.close(memory)
    return order


def unnamed(ran, names):
    """The patterns of `ran`, in its order, that the file's `names` do not hold."""
    names = set(names)
    return [pattern for pattern in ran if pattern not in names]


def stalest(orders, names):
    """Patterns missing on every run, in first-run order."""
    first, *rest = orders
    common = set(first).intersection(*rest)
    return [name for name in unnamed(first, names) if name in common]


def combined(first, second):
    """Keep first-run order and append the paths observed only on the second run."""
    return first + unnamed(second, first)


def self_test():
    """What a name keeps through an ordinary change, and what it does not."""
    assert unnamed(["a", "b", "c"], ["c", "a"]) == ["b"] and unnamed([], ["a"]) == []
    # A scheduled branch can appear on just one run. New code that runs every time counts.
    first = ["held", "b", "one", "a"]
    second = ["a", "two", "held", "b"]
    assert stalest([first, second], ["held"]) == ["b", "a"]
    assert stalest([second, first], ["held"]) == ["a", "b"]
    assert stalest([first, []], []) == []
    assert stalest([first], ["held"]) == ["b", "one", "a"]
    assert stalest([first, second, ["b", "one"]], ["held"]) == ["b"]
    assert stalest([first, second], ["held", "a", "b"]) == []
    assert combined(first, second) == first + ["two"]
    assert combined([], first) == first and combined(first, first) == first
    # A crate's hash, an impl's number in its module, and the number the compiler gives a copy.
    was = "_RNvMs0_NtCshUCiHv8I5f8_5alloc5allocNtB5_6Global18alloc_impl_runtime.7057"
    now = "_RNvMs1_NtCs1gUZZmupoa8_5alloc5allocNtB5_6Global18alloc_impl_runtime.4840"
    assert loose(was) == loose(now), loose(was)
    # (The first impl of a module has no number, until one is written above it.)
    assert loose("_RNvMNtCsa_3std4sync4Flag4done") == loose("_RNvMs_NtCsb_3std4sync4Flag4done")
    assert loose("_RNvXs2_NtCsa_3std4hashNtB5_6HasherNtB7_5Write5write") == loose("_RNvXsl_NtCsa_3std4hashNtB5_6HasherNtB7_5Write5write")
    # Another function, another type and another crate stay apart.
    assert loose(was) != loose(was.replace("alloc_impl_runtime", "alloc_impl_constant"))
    assert loose(was) != loose(was.replace("6Global", "6System"))
    assert loose("_RNvCsa_5kithd4main") != loose("_RNvCsa_4kith4main")
    # Outlining numbers repeated instruction sequences anew at each link. The
    # pattern covers every one of them, including blocks outside this trace.
    assert loose("OUTLINED_FUNCTION_0") == loose("OUTLINED_FUNCTION_17430") == "OUTLINED_FUNCTION_*"
    assert loose("OUTLINED_FUNCTION_init") == "OUTLINED_FUNCTION_init"
    assert loose(OUTLINE_PATTERN) == OUTLINE_PATTERN and re.fullmatch(PATTERN, OUTLINE_PATTERN)
    blocks = {12: ["OUTLINED_FUNCTION_0"], 24: ["alias", "OUTLINED_FUNCTION_1"], 40: ["main"]}
    assert outline_placement(blocks, 24) == (1, 2)
    assert outline_placement(blocks, 25) == (2, 2)
    assert outline_placement({10: ["main"]}, 20) == (0, 0)
    # A pattern is its own pattern (the file holds patterns), and a C name is itself.
    assert loose(loose(was)) == loose(was) and loose("memcpy") == "memcpy"
    assert re.fullmatch(PATTERN, loose(was)), loose(was)
    print("ok")


def main():
    parser = argparse.ArgumentParser(description="Trace kithd at start, through a node's first minute and idle, and write kithd.order, the order the linker lays its code out in.")
    parser.add_argument("--self-test", action="store_true", help="run the name-pattern assertions and nothing else")
    parser.add_argument("--stale", action="store_true", help="write nothing: trace, and fail if more than a few functions that ran are not in kithd.order")
    parser.add_argument("--check", action="store_true", help="write nothing: fail if kithd.order is not in effect in the built kithd")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    kithd, map_file = built()
    known = functions(map_file)
    if args.check:
        with open(ORDER) as file:
            names = file.read().split()
        # (The lowest address a pattern names: the first of them is where the linker starts.)
        where = {}
        for address, there in sorted(known.items(), reverse=True):
            where.update((loose(name), address) for name in there)
        found = [where[name] for name in names if name in where]
        # Together: in the first quarter of its code (in the compiler's order a quarter would be).
        quarter = min(known) + (max(known) - min(known)) // 4
        # The lowest address suffices for an ordinary name. For the outliner
        # pattern it could hide thousands of misplaced blocks, so check them all.
        hot, blocks = outline_placement(known, quarter)
        if OUTLINE_PATTERN not in names or not blocks or hot != blocks:
            sys.exit(f"kithd.order: {hot} of {blocks} outlined blocks near the start; all must be there")
        print(f"{hot} of {blocks} outlined blocks together where the code starts")
        together = sum(address < quarter for address in found)
        print(f"{len(found)} of {len(names)} names in kithd.order are in the built kithd, {together} of them together where its code starts")
        # (An empty file orders nothing; one with names that are gone, less; and a link that
        # did not take the order leaves them all over.)
        sys.exit(0 if names and len(found) >= 0.95 * len(names) and together >= 0.8 * len(found) else 1)
    def trace():
        # (Each pattern once, where the first function it names ran.)
        order = list(dict.fromkeys(loose(name) for name in traced(kithd, known)))
        order = [pattern for pattern in order if re.fullmatch(PATTERN, pattern)]
        missing = [what for what, part in MUST.items() if not any(part in pattern for pattern in order)]
        if missing:
            sys.exit(f"the traced kithd ran no function of {', '.join(missing)}: nothing written")
        return order

    first, second = trace(), trace()
    if args.stale:
        with open(ORDER) as file:
            names = file.read().split()
        # Report both raw counts so a large one-off change remains visible.
        new = stalest([first, second], names)
        print(f"{len(unnamed(first, names))} and {len(unnamed(second, names))} functions missing from kithd.order, "
              f"{len(new)} in both traces (at most {STALE}): {' '.join(new[:8])}")
        sys.exit(0 if len(new) <= STALE else "kithd.order is stale: write it again (python3 ci/order.py) and build")
    order = combined(first, second)
    with open(ORDER, "w") as file:
        file.write("".join(name + "\n" for name in order))
    print(f"{len(order)} of {sum(map(len, known.values()))} functions ran; build again (sh ci/musl.sh) to link them in this order")


if __name__ == "__main__":
    main()
