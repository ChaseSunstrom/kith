#!/usr/bin/env python3
"""Phase 1 acceptance numbers (PLAN.md §7), measured through kithd and the CLI:

  - a container whose image is cached starts in under 150 ms (apply -> first output);
  - 20 containers run, and kithd stays under 30 MB RSS with them;
  - kithd (one thread) answers the API within 100 ms while it starts 20 containers,
    and while it stops them.

Opt-in, like the e2e tests: it pulls an image and needs a delegated cgroup.

    python3 ci/budgets.py && python3 ci/bench.py     # budgets.py builds the static binaries

`--dry-run` alone measures what a dry run costs (time, peak RSS) with 1 000 and 10 000
resources in the store; it needs no image and no cgroup.

    python3 ci/bench.py --compare [--out FILE]

`--compare` measures the same three things on kith and on Docker (and on Kiri, once it can be
driven from here): a container run to its first output with its image cached, a lookup of a
service's name from a container, and one request through that name. Each runtime that cannot
run here gets a row that says why, and no number. The rows are printed, and written to FILE.
"""
import glob
import http.client
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

IMAGE = os.environ.get("KITH_E2E_IMAGE", "mirror.gcr.io/library/busybox:1.36")
START_BUDGET = 0.150  # seconds
RSS_BUDGET = 30 * 1024 * 1024
API_BUDGET = 0.100  # seconds
WORKLOAD = """apiVersion: kith.dev/v1
kind: Workload
metadata: {{ name: {name} }}
spec:
  replicas: {replicas}
  template:
    containers:
      - name: main
        image: {image}
        command: [sh, -c, "echo up; sleep 600"]
        resources: {{ memory: 16Mi }}
"""


class Unix(http.client.HTTPConnection):
    """HTTP over kithd's unix socket."""

    def __init__(self, path):
        super().__init__("kithd")
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(self.path)


def dry_run(bins, tmp):
    """What one dry run (`POST /v1/apply?dryRun=true`, which /v1/diff is too) costs kithd
    with 1 000 and with 10 000 resources in its store: time (median of 20) and peak RSS."""
    path = os.path.join(tmp, "kithd.sock")
    daemon = subprocess.Popen([os.path.join(bins, "kithd"), "--state", os.path.join(tmp, "state"), "--socket", path])

    def post(url, body):
        conn = Unix(path)
        conn.request("POST", url, json.dumps(body), {"Content-Type": "application/json"})
        reply = conn.getresponse()
        text = reply.read()
        conn.close()
        if reply.status != 200:
            sys.exit(f"{url}: {reply.status} {text[:200]!r}")

    def config(i, value="x"):
        return {"apiVersion": "kith.dev/v1", "kind": "ConfigMap", "metadata": {"name": f"c{i}"}, "spec": {"data": {"k": value}}}

    try:
        wait_until(lambda: os.path.exists(path) or daemon.poll() is not None, SOCKET_WAIT, "kithd made no socket")
        if daemon.poll() is not None:
            sys.exit("kithd did not start")
        time.sleep(0.5)
        filled = 0
        for size in (1000, 10000):
            for start in range(filled, size, 500):
                post("/v1/apply", [config(i) for i in range(start, min(start + 500, size))])
            filled = size
            times = []
            for _ in range(20):
                began = time.monotonic()
                post("/v1/apply?dryRun=true", [config(0, "changed")])
                times.append(time.monotonic() - began)
            with open(f"/proc/{daemon.pid}/status") as status:
                rss = int(next(l for l in status if l.startswith("VmHWM:")).split()[1]) * 1024
            print(f"dry run with {size} resources: {statistics.median(times) * 1000:.1f} ms (median of 20), kithd peak RSS {rss / 2**20:.1f} MB")
    finally:
        daemon.send_signal(signal.SIGTERM)
        daemon.wait()


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # The binaries ci/budgets.py just built.
    target = os.path.join(root, os.environ.get("CARGO_TARGET_DIR", "target"))
    bins = os.path.join(target, "x86_64-unknown-linux-musl", "release")
    os.makedirs(os.path.join(root, "target", "tmp"), exist_ok=True)
    if "--compare" in sys.argv:
        return compare_main(root, bins, sys.argv)
    if "--dry-run" in sys.argv:
        with tempfile.TemporaryDirectory(dir=os.path.join(root, "target", "tmp")) as tmp:
            return dry_run(bins, tmp)
    # Under target/: a unix socket path has to stay short.
    with tempfile.TemporaryDirectory(dir=os.path.join(root, "target", "tmp")) as tmp:
        socket = os.path.join(tmp, "kithd.sock")
        daemon = subprocess.Popen([os.path.join(bins, "kithd"), "--state", os.path.join(tmp, "state"), "--socket", socket])
        try:
            wait_until(lambda: os.path.exists(socket) or daemon.poll() is not None, SOCKET_WAIT, "kithd made no socket")
            if daemon.poll() is not None:
                sys.exit("kithd did not start")

            def start(name, replicas):
                """Seconds from `kith apply` to the last replica's first output."""
                path = os.path.join(tmp, name + ".yaml")
                with open(path, "w") as f:
                    f.write(WORKLOAD.format(name=name, replicas=replicas, image=IMAGE))
                began = time.monotonic()
                kith = [os.path.join(bins, "kith"), "--socket", socket]
                subprocess.run([*kith, "apply", "-f", path], check=True, stdout=subprocess.DEVNULL)
                while True:
                    logs = glob.glob(os.path.join(tmp, "state", "logs", f"w_default_{name}_*_main.out"))
                    if len(logs) == replicas and all(os.path.getsize(log) for log in logs):
                        return time.monotonic() - began
                    if time.monotonic() - began > 120:
                        sys.exit(f"{name}: not up after 120 s")
                    time.sleep(0.001)

            print(f"first start, with the pull: {start('cold', 1) * 1000:.0f} ms")
            cached = statistics.median(start(f"cached{i}", 1) for i in range(5))
            twenty = start("twenty", 20)

            # kithd is one thread: how long does the API go quiet while it starts 20 more?
            with open(os.path.join(tmp, "burst.yaml"), "w") as f:
                f.write(WORKLOAD.format(name="burst", replicas=20, image=IMAGE))
            kith = [os.path.join(bins, "kith"), "--socket", socket]
            subprocess.run([*kith, "apply", "-f", os.path.join(tmp, "burst.yaml")], check=True, stdout=subprocess.DEVNULL)
            stall, during = 0, 0

            def burst_up():
                logs = glob.glob(os.path.join(tmp, "state", "logs", "w_default_burst_*_main.out"))
                return len(logs) == 20 and all(os.path.getsize(log) for log in logs)

            # Only calls made before the burst is up count: later ones measure an idle kithd.
            deadline = time.monotonic() + 120
            while not burst_up():
                if time.monotonic() > deadline:
                    sys.exit("burst: not up after 120 s")
                began = time.monotonic()
                subprocess.run([*kith, "get", "ConfigMap"], check=True, stdout=subprocess.DEVNULL)
                stall = max(stall, time.monotonic() - began)
                during += 1
            time.sleep(1)
            # Peak, not current: a spike while 20 start at once counts too.
            with open(f"/proc/{daemon.pid}/status") as status:
                rss = int(next(l for l in status if l.startswith("VmHWM:")).split()[1]) * 1024
            listing = subprocess.run([os.path.join(bins, "kith"), "--socket", socket, "get", "-o", "json"], check=True, capture_output=True)
            running = sum(w["status"]["ready"] for w in json.loads(listing.stdout))
            total = sum(w["spec"].get("replicas", 1) for w in json.loads(listing.stdout))

            # And while it stops those 20: a unit's stop kills it and removes its cgroup.
            def units():
                # (kithd adopts its containers: each one's first process is its child.)
                count = 0
                for stat in glob.glob("/proc/[0-9]*/stat"):
                    try:
                        with open(stat) as f:
                            count += f.read().rsplit(")", 1)[1].split()[1] == str(daemon.pid)
                    except OSError:
                        pass
                return count

            before = units()
            subprocess.run([*kith, "delete", "Workload/burst"], check=True, stdout=subprocess.DEVNULL)
            halt, stopping, until = 0, 0, time.monotonic() + 3
            while time.monotonic() < until:
                began = time.monotonic()
                subprocess.run([*kith, "get", "ConfigMap"], check=True, stdout=subprocess.DEVNULL)
                halt = max(halt, time.monotonic() - began)
                stopping += 1
            stopped = before - units()
        finally:
            daemon.send_signal(signal.SIGTERM)
            daemon.wait()

    results = [
        ("cached start (median of 5)", cached <= START_BUDGET, f"{cached * 1000:.0f} ms (budget {START_BUDGET * 1000:.0f} ms)"),
        ("containers still running", running == total == 46, f"{running} of {total}"),
        (
            "slowest API call while 20 containers start",
            during >= 3 and stall <= API_BUDGET,
            f"{stall * 1000:.0f} ms over {during} calls during the burst (budget {API_BUDGET * 1000:.0f} ms, at least 3 calls)",
        ),
        (
            "slowest API call while 20 containers stop",
            stopped == 20 and stopping >= 3 and halt <= API_BUDGET,
            f"{halt * 1000:.0f} ms over {stopping} calls in the 3 s after the delete, {stopped} of 20 stopped in them (budget {API_BUDGET * 1000:.0f} ms, at least 3 calls)",
        ),
        (f"kithd peak RSS with {total} containers", rss <= RSS_BUDGET, f"{rss / 2**20:.1f} MB (budget {RSS_BUDGET / 2**20:.0f} MB)"),
    ]
    print(f"20 replicas up: {twenty * 1000:.0f} ms")
    for name, ok, detail in results:
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {detail}")
    if not all(ok for _, ok, _ in results):
        sys.exit(1)


# --compare. The rows sit beside ci/compare.sh's (its k3s rows are the same kind of thing). Each
# measure is the median of COMPARE_REPEATS runs, with the lowest and highest.
COMPARE_REPEATS = 5
# (/tmp is a tmpfs for a container of kith's, so the image's read-only root does not stop the server.)
COMPARE_SERVE = "mkdir -p /tmp/www && echo ok >/tmp/www/index.html && httpd -f -p 8080 -h /tmp/www"
COMPARE_LOOKUP_NAME = "web.default.kith"  # (kith's name for a Service: NAME.NAMESPACE.kith)
SOCKET_WAIT = 60  # seconds for kithd to make its socket


def wait_until(ok, seconds, what):
    deadline = time.monotonic() + seconds
    while not ok():
        if time.monotonic() > deadline:
            sys.exit(f"{what}: still not so after {seconds} s")
        time.sleep(0.01)


def reason(e):
    """Why a call failed, as one line that cannot split a row of a table: the last line it printed to stderr, if any."""
    text = str(e)
    printed = [line for line in (getattr(e, "stderr", None) or "").splitlines() if line.strip()]
    if printed:
        text += f": {printed[-1]}"
    return " ".join(text.replace("|", "/").split())


def resolves_to(name):
    """A checker of nslookup's output: the address printed after the line that names `name` (busybox's
    `Name:` line, then its `Address:`), which must be an address. The server's own address, printed
    before, does not count, and nor does a name that is not `name`."""

    def check(text):
        lines = [line.strip() for line in text.splitlines()]
        for i, line in enumerate(lines):
            if line.startswith("Name:") and line[len("Name:") :].strip().rstrip(".") == name:
                for after in lines[i + 1 :]:
                    found = re.match(r"Address(?: \d+)?:\s*(\S+)", after)
                    if found:
                        try:
                            ipaddress.ip_address(found.group(1))
                        except ValueError:
                            return False
                        return True
                return False
        return False

    return check


def answered(call, ok, what):
    """The seconds `call()` takes, which must succeed and give `ok(stdout)`: a time for a wrong answer is no number."""
    began = time.monotonic()
    got = call()
    took = time.monotonic() - began
    if got.returncode != 0 or not ok(got.stdout):
        sys.exit(f"{what}: exit {got.returncode}, said {got.stdout[:200]!r} {got.stderr[:200]!r}")
    return took


def measure_names(ready, lookup, request, resolved):
    """The seconds of COMPARE_REPEATS lookups and of as many requests, after `ready()`. Where the server
    never answers or a lookup is wrong, both rows say why; where only a request fails, its row says so.
    The runtime's starts are kept either way: a failure is a row, not the loss of the run."""
    try:
        ready()
        lookups = [answered(lookup, resolved, "lookup") for _ in range(COMPARE_REPEATS)]
    except (SystemExit, subprocess.CalledProcessError, OSError) as e:
        return f"failed: {reason(e)}", f"failed: {reason(e)}"
    try:
        requests = [answered(request, lambda said: said.strip() == "ok", "request") for _ in range(COMPARE_REPEATS)]
    except (SystemExit, subprocess.CalledProcessError, OSError) as e:
        requests = f"failed: {reason(e)}"
    return lookups, requests


def compare_workload(name, command, service_port=None, pod=False):
    """A one-replica kith Workload (and its Service, when a port is given) with its first output named.
    A pod has a network of its own, which the name of a Service needs; kithd gives one only as root."""
    pod_line = "    pod: true\n" if pod else ""
    text = f"""apiVersion: kith.dev/v1
kind: Workload
metadata: {{ name: {name}, labels: {{ app: {name} }} }}
spec:
  replicas: 1
  template:
{pod_line}    containers:
      - name: main
        image: {IMAGE}
        command: [sh, -c, "echo up; {command}"]
"""
    if service_port:
        text += f"        ports: [{{ port: {service_port} }}]\n"
        text += f"""---
apiVersion: kith.dev/v1
kind: Service
metadata: {{ name: {name} }}
spec:
  selector: {{ app: {name} }}
  ports: [{{ port: {service_port} }}]
"""
    return text


class Docker:
    """The three measures on Docker: a container run to its first output, a lookup of a container's
    name from another on its network, and one request to it. A run's start is timed to within one
    `docker logs` call, which is the same kind of cost in every run."""

    def __init__(self, image):
        self.image = image
        self.tag = f"kithbench-{os.getpid()}"

    def run(self, *args, check=True):
        return subprocess.run(["docker", *args], capture_output=True, text=True, check=check)

    def measure(self):
        self.run("pull", self.image)
        starts = []
        for i in range(COMPARE_REPEATS):
            name = f"{self.tag}-start{i}"
            try:
                began = time.monotonic()
                self.run("run", "-d", "--name", name, self.image, "sh", "-c", "echo up; sleep 600")
                wait_until(lambda: "up" in self.run("logs", name, check=False).stdout, 120, f"{name} printed nothing")
                starts.append(time.monotonic() - began)
            finally:
                self.run("rm", "-f", name, check=False)
        net, server, client = self.tag, f"{self.tag}-web", f"{self.tag}-client"
        url = f"http://{server}:8080/"
        self.run("network", "create", net)
        try:
            self.run("run", "-d", "--name", server, "--network", net, self.image, "sh", "-c", COMPARE_SERVE)
            self.run("run", "-d", "--name", client, "--network", net, self.image, "sleep", "600")
            lookups, requests = measure_names(
                lambda: wait_until(lambda: self.run("exec", client, "wget", "-qO-", url, check=False).returncode == 0, 120, "the server did not answer"),
                lambda: self.run("exec", client, "nslookup", server, check=False),
                lambda: self.run("exec", client, "wget", "-qO-", url, check=False),
                resolves_to(server),
            )
        finally:
            self.run("rm", "-f", server, client, check=False)
            self.run("network", "rm", net, check=False)
        return {"start": starts, "lookup": lookups, "request": requests}


def kith_measure(bins, tmp):
    """The three measures on kith. A Workload runs to its first output, its image cached: one start
    before the clock, which pulls the image, as main()'s cold start does. Then the name of a Service
    is looked up, and a request sent through it, from the client's pod (`client-0`, by `kith exec`).
    A pod gets a network only where kithd is root, so anywhere else the name rows say so and the
    starts still run."""
    socket_path = os.path.join(tmp, "kithd.sock")
    kith = [os.path.join(bins, "kith"), "--socket", socket_path]
    url = "http://web.default.kith:8080/"
    daemon = subprocess.Popen([os.path.join(bins, "kithd"), "--state", os.path.join(tmp, "state"), "--socket", socket_path])

    def apply(name, text):
        path = os.path.join(tmp, name + ".yaml")
        with open(path, "w") as f:
            f.write(text)
        subprocess.run([*kith, "apply", "-f", path], check=True, capture_output=True, text=True)

    def delete(name):
        subprocess.run([*kith, "delete", f"Workload/{name}"], check=True, capture_output=True, text=True)

    def up(name):
        logs = glob.glob(os.path.join(tmp, "state", "logs", f"w_default_{name}_*_main.out"))
        return len(logs) == 1 and os.path.getsize(logs[0]) > 0

    def exec_in_client(*argv):
        return subprocess.run([*kith, "exec", "-n", "default", "client-0", "--", *argv], capture_output=True, text=True, check=False)

    try:
        wait_until(lambda: os.path.exists(socket_path) or daemon.poll() is not None, SOCKET_WAIT, "kithd made no socket")
        if daemon.poll() is not None:
            sys.exit("kithd did not start")
        apply("warm", compare_workload("warm", "sleep 600"))
        wait_until(lambda: up("warm"), 120, "warm printed nothing")
        delete("warm")
        starts = []
        for i in range(COMPARE_REPEATS):
            name = f"start{i}"
            began = time.monotonic()
            apply(name, compare_workload(name, "sleep 600"))
            wait_until(lambda: up(name), 120, f"{name} printed nothing")
            starts.append(time.monotonic() - began)
            delete(name)
        if os.geteuid() != 0:
            why = "not run: kithd is not root here, and a pod, which a Service's name needs, has its network only as root"
            return {"start": starts, "lookup": why, "request": why}

        def ready():
            apply("web", compare_workload("web", COMPARE_SERVE, service_port=8080, pod=True))
            apply("client", compare_workload("client", "sleep 600", pod=True))
            wait_until(lambda: up("web") and up("client"), 120, "the server and the client did not start")
            wait_until(lambda: exec_in_client("wget", "-qO-", url).returncode == 0, 120, "the Service did not answer")

        lookups, requests = measure_names(
            ready,
            lambda: exec_in_client("nslookup", COMPARE_LOOKUP_NAME),
            lambda: exec_in_client("wget", "-qO-", url),
            resolves_to(COMPARE_LOOKUP_NAME),
        )
    finally:
        daemon.send_signal(signal.SIGTERM)
        daemon.wait()
    return {"start": starts, "lookup": lookups, "request": requests}


def format_compare(results):
    """The rows for `results`: {runtime: its measures, or the reason it did not run}. A measure is
    its median, with the lowest and highest of its runs; a runtime that did not run has no number."""
    names = ("kith", "Docker", "Kiri")
    measures = (
        ("Cached start (run to its first output)", "start"),
        ("Service name lookup (from a container)", "lookup"),
        ("One request through the name", "request"),
    )

    def cell(value, key):
        # (A runtime's value is a reason, or its measures: each a list of seconds, or a reason of its own.)
        got = value if isinstance(value, str) else value[key]
        if isinstance(got, str):
            return got if got.startswith(("failed", "not run")) else f"not run: {got}"
        found = sorted(got)
        return f"{statistics.median(found) * 1000:.0f} ms ({found[0] * 1000:.0f} to {found[-1] * 1000:.0f}, {len(found)} runs)"

    lines = [f"| | {' | '.join(names)} |", "| --- " * (len(names) + 1) + "|"]
    for label, key in measures:
        lines.append(f"| {label} | " + " | ".join(cell(results[name], key) for name in names) + " |")
    return lines


def compare_main(root, bins, argv):
    out = argv[argv.index("--out") + 1] if "--out" in argv else None
    results = {}
    # (Each runtime's failure is its row's: the others still run.)
    if not os.path.exists(os.path.join(bins, "kithd")) or not os.path.exists(os.path.join(bins, "kith")):
        results["kith"] = "kithd is not built"
    else:
        try:
            with tempfile.TemporaryDirectory(dir=os.path.join(root, "target", "tmp")) as tmp:
                results["kith"] = kith_measure(bins, tmp)
        except (SystemExit, subprocess.CalledProcessError, OSError) as e:
            results["kith"] = f"failed: {reason(e)}"
    if shutil.which("docker") is None:
        results["Docker"] = "no docker on PATH"
    elif subprocess.run(["docker", "info"], capture_output=True).returncode:
        results["Docker"] = "docker info fails (no daemon, or no access to it)"
    else:
        try:
            results["Docker"] = Docker(IMAGE).measure()
        except (SystemExit, subprocess.CalledProcessError, OSError) as e:
            results["Docker"] = f"failed: {reason(e)}"
    # (Kiri's command line is not known to this script: it is said so, not guessed.)
    results["Kiri"] = "not installed" if shutil.which("kiri") is None else "installed, but bench.py cannot drive it yet"
    lines = format_compare(results)
    print("\n".join(lines))
    if out:
        with open(out, "w") as f:
            f.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    main()
