"""packages/home-dns against stand-ins on 127.0.0.1: a kith node that asks for a client certificate,
AdGuard Home, Technitium and a UniFi gateway, each as its published API describes it. Offline."""

import base64
import hashlib
import http.server
import importlib.util
import json
import pathlib
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.parse

SCRIPT = pathlib.Path(__file__).parent.parent / "packages/home-dns/templates/_push.py"
spec = importlib.util.spec_from_file_location("home_dns", SCRIPT)
push = importlib.util.module_from_spec(spec)
spec.loader.exec_module(push)


def certificates(at):
    """A CA, and what it signed for `kith` and for a pod."""
    run = lambda *args: subprocess.run(["openssl", *args], cwd=at, check=True, capture_output=True)
    new = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    run("req", "-x509", *new, "-keyout", "ca.key", "-out", "ca.crt", "-days", "2", "-subj", "/CN=ca")
    for name, subject in [("node", "kith"), ("tls", "home-dns")]:
        run("req", *new, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={subject}")
        (at / f"{name}.ext").write_text(f"subjectAltName=DNS:{subject}\n")
        sign = ["-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", f"{name}.ext"]
        run("x509", "-req", "-in", f"{name}.csr", *sign, "-out", f"{name}.crt")


class StandIn(http.server.BaseHTTPRequestHandler):
    """`self.server.answer(method, path, query, body, headers)` gives (status, JSON)."""

    protocol_version = "HTTP/1.1"

    def _any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        at = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(at.query))
        self.server.asked.append((self.command, at.path))
        status, said = self.server.answer(self.command, at.path, query, body, self.headers)
        text = said.encode() if isinstance(said, str) else json.dumps(said).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    do_GET = do_POST = do_PUT = do_DELETE = _any

    def log_message(self, *_):
        pass


def serve(test, answer, context=None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
    server.answer, server.asked, server.daemon_threads = answer, [], True
    # (A refused handshake is what some of these tests are about, not something to print.)
    server.handle_error = lambda *_: None
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return server


def node(name, address, state="ready", **serves):
    return {"kind": "Node", "metadata": {"name": name}, "spec": {}, "status": {"address": address, "state": state, "serves": serves}}


def service(name, host, status=None):
    status = {"address": "fd00::1", "expose": None} if status is None else status
    return {"kind": "Service", "metadata": {"name": name}, "spec": {"expose": {"host": host}}, "status": status}


class AdGuard:
    def __init__(self):
        self.rewrites, self.fail = [], False

    def __call__(self, method, path, query, body, headers):
        if headers["Authorization"] != "Basic " + base64.b64encode(b"ada:secret").decode():
            return 401, "no"
        if self.fail and method == "POST":
            return 500, "disk full"
        if (method, path) == ("GET", "/control/rewrite/list"):
            return 200, self.rewrites
        entry = json.loads(body)
        assert set(entry) == {"domain", "answer"}
        if (method, path) == ("POST", "/control/rewrite/add"):
            self.rewrites.append({**entry, "enabled": True})
        elif (method, path) == ("POST", "/control/rewrite/delete"):
            self.rewrites = [r for r in self.rewrites if (r["domain"], r["answer"]) != (entry["domain"], entry["answer"])]
        else:
            return 404, "no such path"
        return 200, "OK"

    def answers(self):
        return sorted((r["domain"], r["answer"]) for r in self.rewrites)


class Technitium:
    def __init__(self):
        self.entries = [{"name": "example.test", "type": "SOA", "rData": {}}]

    def __call__(self, method, path, query, body, headers):
        said = dict(urllib.parse.parse_qsl(body))
        if headers["Authorization"] != "Bearer a-token" or method != "POST":
            return 200, {"status": "invalid-token", "errorMessage": "Invalid token or session expired."}
        if said["zone"] != "example.test":
            return 200, {"status": "error", "errorMessage": f"No such zone was found: {said['zone']}"}
        if path.endswith("/records/get"):
            return 200, {"status": "ok", "response": {"records": self.entries}}
        field = "cname" if said["type"] == "CNAME" else "ipAddress"
        entry = {"name": said["domain"], "type": said["type"], "rData": {field: said[field]}}
        if path.endswith("/records/add"):
            self.entries.append(entry)
        elif path.endswith("/records/delete"):
            self.entries.remove(entry)
        return 200, {"status": "ok", "response": {}}


class UniFi:
    """A page holds two things at most, whatever is asked, so that every list is of several pages."""

    BASE = "/proxy/network/integration/v1"

    def __init__(self):
        self.policies = {"p0": {"id": "p0", "type": "FORWARD_DOMAIN", "enabled": True, "domain": "corp.test", "ipAddress": "192.0.2.9"}}
        dhcp = {"mode": "SERVER", "leaseTimeSeconds": 86400, "pingConflictDetectionEnabled": True}
        v4 = {"autoScaleEnabled": False, "hostIpAddress": "192.0.2.1", "prefixLength": 24, "dhcpConfiguration": dhcp}
        common = {"management": "GATEWAY", "enabled": True, "metadata": {"origin": "USER"}, "zoneId": "z"}
        self.networks = {
            "n1": {"id": "n1", "name": "Guests", "vlanId": 3, **common},
            "n2": {"id": "n2", "name": "Home", "vlanId": 2, "ipv4Configuration": v4, **common},
        }
        self.puts = []

    def _page(self, query, things):
        start = int(query["offset"])
        data = things[start : start + min(int(query["limit"]), 2)]
        return 200, {"offset": start, "limit": 2, "count": len(data), "totalCount": len(things), "data": data}

    def __call__(self, method, path, query, body, headers):
        if headers["X-API-KEY"] != "a-token":
            return 401, {"message": "Missing credentials"}
        assert path.startswith(self.BASE), path
        path = path[len(self.BASE) :]
        if path == "/sites":
            sites = [{"id": f"s{n}", "internalReference": f"ref{n}", "name": f"Site {n}"} for n in range(3)]
            return self._page(query, sites + [{"id": "home", "internalReference": "default", "name": "Default"}])
        at = re.fullmatch(r"/sites/home/(dns/policies|networks)(?:/(\w+))?", path)
        assert at, path
        things = self.policies if at[1] == "dns/policies" else self.networks
        if method == "GET":
            return (200, things[at[2]]) if at[2] else self._page(query, list(things.values()))
        if method == "DELETE":
            del things[at[2]]
            return 200, ""
        said = json.loads(body)
        assert "id" not in said and "metadata" not in said, said
        if method == "PUT":
            self.puts.append(said)
            things[at[2]] = {**said, "id": at[2], "metadata": {"origin": "USER"}}
            return 200, things[at[2]]
        fields = {"A_RECORD": "ipv4Address", "AAAA_RECORD": "ipv6Address", "CNAME_RECORD": "targetDomain"}
        assert set(said) == {"type", "enabled", "domain", "ttlSeconds", fields[said["type"]]}, said
        new = f"p{len(self.policies)}x{len(said['domain'])}"
        things[new] = {**said, "id": new}
        return 201, things[new]


class HomeDns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = pathlib.Path(tempfile.mkdtemp(prefix="home-dns-"))
        cls.addClassCleanup(shutil.rmtree, cls.pki)
        certificates(cls.pki)
        cls.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((cls.pki / "node.crt").read_text())).hexdigest()

    def setUp(self):
        self.said, push.say = [], lambda text: self.said.append(text)
        self.state = pathlib.Path(tempfile.mkdtemp(prefix="home-dns-"))
        self.addCleanup(shutil.rmtree, self.state)
        self.cluster = [
            node("a", "192.0.2.10:7443", ingress=True, dns=53),
            node("b", "192.0.2.11:7443", ingress=True),
            node("gone", "192.0.2.12:7443", state="unreachable", ingress=True, dns=53),
            node("roams", "[fd00::5]:7443", ingress=True, dns=53),
            node("meshed", "[fd00::6]:7443", dns=53),
            service("web", "Web.apps.example.test"),
            service("other", "www.elsewhere.test"),
            service("late", "web2.apps.example.test", {"address": "fd00::2", "expose": {"state": "refused"}}),
            {"kind": "DNSZone", "metadata": {"name": "all"}, "spec": {"domain": "example.test"}},
            {"kind": "DNSZone", "metadata": {"name": "some"}, "spec": {"domain": "example.test", "clients": ["192.0.2.0/28"]}},
            self.record("nas", "all", "nas", "A", ["192.0.2.20"]),
            self.record("tv", "all", "tv", "CNAME", ["nas.example.test."]),
            self.record("text", "all", "nas", "TXT", ["hello"]),
            self.record("some", "some", "secret", "A", ["192.0.2.21"]),
            self.record("bad", "all", "bad", "A", ["192.0.2.22"], state="error"),
        ]
        self.cluster[4]["status"]["lan"] = "192.0.2.13:7443"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.pki / "node.crt", self.pki / "node.key")
        context.load_verify_locations(self.pki / "ca.crt")
        context.verify_mode = ssl.CERT_REQUIRED
        self.kith = serve(self, self.resources, context)
        self.point(self.kith)
        self.names = set()

    @staticmethod
    def record(name, zone, at, kind, values, state="served"):
        spec = {"zone": zone, "name": at, "type": kind, "values": values}
        return {"kind": "DNSRecord", "metadata": {"name": name}, "spec": spec, "status": {"state": state}}

    def resources(self, method, path, query, body, headers):
        assert (method, path) == ("GET", "/v1/resources"), path
        return 200, [r for r in self.cluster if r["kind"] == query["kind"]]

    def point(self, kith):
        (self.pki / "address").write_text(f"127.0.0.1:{kith.server_port}")

    def round(self, kind, server, **more):
        scheme = "https" if kind == "unifi" else "http"
        env = {
            "DNS_KIND": kind, "DNS_URL": f"{scheme}://127.0.0.1:{server.server_port}", "DNS_DOMAINS": "example.test",
            "DNS_USER": "ada", "DNS_PASSWORD": "secret", "DNS_TOKEN": "a-token", "KITH_IDENTITY": str(self.pki),
            "DNS_STATE": str(self.state / "made.json"), "DNS_PIN": self.pin if kind == "unifi" else "",
            "DNS_PLAIN": "true", **more,
        }  # fmt: skip
        push.round_of(env, self.names)

    WANT = [
        ("nas.example.test", "192.0.2.20"),
        ("tv.example.test", "nas.example.test"),
        ("web.apps.example.test", "192.0.2.10"),
        ("web.apps.example.test", "192.0.2.11"),
    ]

    def test_adguard_gets_what_kith_answers_and_loses_it_again(self):
        there = AdGuard()
        there.rewrites = [{"domain": "router.example.test", "answer": "192.0.2.1", "enabled": True}]
        mine = ("router.example.test", "192.0.2.1")
        server = serve(self, there)
        self.round("adguard", server)
        self.assertEqual(there.answers(), sorted([*self.WANT, mine]))
        # Nothing changed: nothing is written.
        server.asked.clear()
        self.round("adguard", server)
        self.assertEqual(server.asked, [("GET", "/control/rewrite/list")])
        # A Service gone, a node gone, and a name's address changed.
        self.cluster = [r for r in self.cluster if r["metadata"]["name"] != "b"]
        self.cluster[-5]["spec"]["values"] = ["192.0.2.30"]
        self.round("adguard", server)
        now = [("nas.example.test", "192.0.2.30"), *self.WANT[1:3], mine]
        self.assertEqual(there.answers(), sorted(now))
        self.cluster = [r for r in self.cluster if r["metadata"]["name"] != "web"]
        self.round("adguard", server)
        self.assertEqual(there.answers(), sorted([now[0], now[1], mine]))

    def test_what_somebody_else_made_is_never_changed(self):
        there = AdGuard()
        there.rewrites = [
            {"domain": "web.apps.example.test", "answer": "192.0.2.99", "enabled": True},
            {"domain": "nas.example.test", "answer": "192.0.2.20", "enabled": True},
        ]
        server = serve(self, there)
        for _ in range(2):
            self.round("adguard", server)
        self.assertEqual(there.answers(), sorted([("web.apps.example.test", "192.0.2.99"), *self.WANT[:2]]))
        # (Said once, not every round.)
        self.assertEqual(len([s for s in self.said if "did not make" in s]), 1, self.said)
        # The same record as one of kith's, made by hand: it stays when kith's goes.
        self.cluster = [r for r in self.cluster if r["kind"] != "DNSRecord"]
        self.round("adguard", server)
        self.assertEqual(there.answers(), [("nas.example.test", "192.0.2.20"), ("web.apps.example.test", "192.0.2.99")])

    def test_a_read_that_fails_or_an_empty_cluster_removes_nothing(self):
        there = AdGuard()
        server = serve(self, there)
        self.round("adguard", server)
        whole = there.answers()
        full = self.cluster
        # No node serves ingress for the moment.
        self.cluster = [r for r in full if r["kind"] != "Node"]
        with self.assertRaisesRegex(push.Failed, "no node that serves ingress"):
            self.round("adguard", server)
        # A store restored empty reads as a success: all four records would go.
        self.cluster = []
        with self.assertRaisesRegex(push.Failed, "4 of the 4 records"):
            self.round("adguard", server)
        self.round("adguard", server, DNS_SHRINK="100")
        self.assertEqual(there.answers(), [])
        self.cluster = full
        self.round("adguard", server)
        refused = serve(self, lambda *_: (403, {"error": "may not list Node"}))
        # (Not TLS at all: the control node cannot be reached as one.)
        self.point(refused)
        with self.assertRaises(push.Failed):
            self.round("adguard", server)
        self.assertEqual(there.answers(), whole)

    def test_a_stop_between_writing_down_and_making_leaves_nothing_unknown(self):
        there = AdGuard()
        server = serve(self, there)
        there.fail = True
        with self.assertRaisesRegex(push.Failed, "500"):
            self.round("adguard", server)
        self.assertEqual(len(json.loads((self.state / "made.json").read_text())["records"]), 4)
        there.fail = False
        # (One of them did arrive, and then nothing wants it any more.)
        there.rewrites = [{"domain": "web.apps.example.test", "answer": "192.0.2.10", "enabled": True}]
        self.cluster = [r for r in self.cluster if r["kind"] != "Service"]
        self.round("adguard", server)
        self.assertEqual(there.answers(), self.WANT[:2])
        # What it made cannot be read: nothing is changed.
        (self.state / "made.json").write_text("{")
        self.cluster = []
        with self.assertRaisesRegex(push.Failed, "cannot be read"):
            self.round("adguard", server)
        self.assertEqual(there.answers(), self.WANT[:2])

    def test_one_name_the_server_refuses_does_not_keep_the_others_out(self):
        there = AdGuard()

        def picky(method, path, query, body, headers):
            if method == "POST" and "nas.example.test" in json.loads(body)["domain"]:
                return 400, "not that one"
            return there(method, path, query, body, headers)

        server = serve(self, picky)
        with self.assertRaisesRegex(push.Failed, "nas.example.test A 192.0.2.20: .*not that one"):
            self.round("adguard", server)
        self.assertEqual(there.answers(), self.WANT[1:])
        # One it will not let go of is still its own, and goes when it can.
        there.rewrites.append({"domain": "nas.example.test", "answer": "192.0.2.20", "enabled": True})
        self.cluster = [r for r in self.cluster if r["metadata"]["name"] != "nas"]
        with self.assertRaisesRegex(push.Failed, "not that one"):
            self.round("adguard", server)
        server.answer = there
        self.round("adguard", server)
        self.assertEqual(there.answers(), self.WANT[1:])

    def test_technitium(self):
        there = Technitium()
        server = serve(self, there)
        self.round("technitium", server)
        made = sorted((e["name"], *e["rData"].values()) for e in there.entries if e["rData"])
        self.assertEqual(made, self.WANT)
        # A name that becomes an alias: the address goes first, a CNAME has its name to itself.
        self.cluster[-5]["spec"].update(type="CNAME", values=["box.example.test"])
        self.round("technitium", server)
        self.assertIn({"name": "nas.example.test", "type": "CNAME", "rData": {"cname": "box.example.test"}}, there.entries)
        self.assertLess(
            self.said.index("removed nas.example.test A 192.0.2.20"),
            self.said.index("added nas.example.test CNAME box.example.test"),
        )
        # What it refuses it answers with 200.
        with self.assertRaisesRegex(push.Failed, "Invalid token"):
            self.round("technitium", server, DNS_TOKEN="old")
        with self.assertRaisesRegex(push.Failed, "No such zone"):
            self.round("technitium", server, DNS_ZONES="elsewhere.test")

    def unifi(self, answer):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.pki / "node.crt", self.pki / "node.key")
        return serve(self, answer, context)

    def test_unifi_policies_and_dhcp(self):
        there = UniFi()
        server = self.unifi(there)
        self.round("unifi", server)
        value = lambda p: p.get("ipv4Address") or p.get("targetDomain")
        made = sorted((p["domain"], value(p)) for p in there.policies.values() if p["type"] != "FORWARD_DOMAIN")
        self.assertEqual((made, there.puts), (self.WANT, []))
        # DHCP: only the network that is named, the whole of it sent back, the gateway last.
        self.round("unifi", server, DNS_DHCP_NETWORK="Home")
        (put,) = there.puts
        self.assertEqual((put["vlanId"], put["zoneId"], put["management"]), (2, "z", "GATEWAY"))
        dhcp = put["ipv4Configuration"]["dhcpConfiguration"]
        self.assertEqual(dhcp["dnsServerIpAddressesOverride"], ["192.0.2.10", "192.0.2.13", "192.0.2.1"])
        self.assertEqual(dhcp["leaseTimeSeconds"], 86400)
        # What it was before is kept, and a round that changes nothing writes nothing.
        self.assertEqual(json.loads((self.state / "made.json").read_text())["dhcp"], {"Home": None})
        self.round("unifi", server, DNS_DHCP_NETWORK="Home")
        self.assertEqual(len(there.puts), 1)
        # No node answers DNS: the setting stays.
        for at in self.cluster:
            (at.get("status") or {}).get("serves", {}).pop("dns", None)
        with self.assertRaisesRegex(push.Failed, "no node answers DNS"):
            self.round("unifi", server, DNS_DHCP_NETWORK="Home")
        self.assertEqual(len(there.puts), 1)
        # The key of a policy is its id: it is that one that goes.
        self.cluster = [r for r in self.cluster if r["metadata"]["name"] != "tv"]
        self.round("unifi", server)
        left = [p for p in there.policies.values() if p["type"] == "CNAME_RECORD"]
        self.assertEqual((left, "p0" in there.policies), ([], True))

    def test_an_address_written_in_another_way_is_still_its_own(self):
        """kith keeps an address as it was typed, and a server answers it in its normal form."""
        self.cluster.append(self.record("six", "all", "six", "AAAA", ["2001:DB8:0:0::1"]))

        class Normal(AdGuard):
            def __call__(self, method, path, query, body, headers):
                if path.endswith("/add"):
                    entry = json.loads(body)
                    if ":" in entry["answer"]:
                        body = json.dumps({**entry, "answer": "2001:db8::1"}).encode()
                return super().__call__(method, path, query, body, headers)

        there = Normal()
        server = serve(self, there)
        for _ in range(2):
            self.round("adguard", server)
        self.assertIn(("six.example.test", "2001:db8::1"), there.answers())
        self.assertEqual([s for s in self.said if "did not make" in s], [])
        self.cluster.pop()
        self.round("adguard", server)
        self.assertEqual(there.answers(), self.WANT)
        # What an earlier version wrote down in the other form is its own too.
        made = {"records": [["six.example.test", "AAAA", "2001:db8:0::1"]]}
        (self.state / "old.json").write_text(json.dumps(made))
        there.rewrites.append({"domain": "six.example.test", "answer": "2001:db8::1"})
        self.round("adguard", server, DNS_STATE=str(self.state / "old.json"))
        self.assertNotIn("six.example.test", [name for name, _ in there.answers()])

    def test_of_two_equal_policies_its_own_goes(self):
        there = UniFi()
        server = self.unifi(there)
        self.round("unifi", server)
        (own,) = [at for at, p in there.policies.items() if p.get("ipv4Address") == "192.0.2.20"]
        # The owner makes one that says the same, after it in the list; and it is that of the owner that stays.
        there.policies["mine"] = {**there.policies[own], "id": "mine"}
        whole = list(self.cluster)
        self.cluster = [r for r in whole if r["metadata"]["name"] != "nas"]
        self.round("unifi", server)
        self.assertEqual((own in there.policies, "mine" in there.policies), (False, True))
        # Which of two is its own is not known (it stopped before it wrote that down): both stay, and it says so.
        self.cluster = whole
        del there.policies["mine"]
        self.round("unifi", server)
        made = json.loads((self.state / "made.json").read_text())
        (self.state / "made.json").write_text(json.dumps({"records": made["records"]}))
        (own,) = [at for at, p in there.policies.items() if p.get("ipv4Address") == "192.0.2.20"]
        there.policies["mine"] = {**there.policies[own], "id": "mine"}
        self.cluster = [r for r in whole if r["metadata"]["name"] != "nas"]
        self.round("unifi", server)
        self.assertEqual((own in there.policies, "mine" in there.policies), (True, True))
        unsure = [s for s in self.said if "its own is not known" in s]
        self.assertEqual(len(unsure), 1, self.said)

    def test_one_it_made_again_is_still_its_own(self):
        """Its own is taken away by hand and still wanted: it makes another, in a round that stops early or by a
        gateway that does not say what it calls it. That one goes when the name does."""
        whole = list(self.cluster)
        for says_so in (True, False):
            with self.subTest(says_so=says_so):
                self.cluster = list(whole)
                there, state = UniFi(), str(self.state / f"again-{says_so}.json")

                def answer(method, path, query, body, headers):
                    if method == "POST" and json.loads(body)["type"] == "AAAA_RECORD":
                        return 500, {"message": "not that one"}
                    status, said = there(method, path, query, body, headers)
                    return (status, "") if method == "POST" and not says_so else (status, said)

                server = self.unifi(answer)
                self.round("unifi", server, DNS_STATE=state)
                (own,) = [at for at, p in there.policies.items() if p.get("ipv4Address") == "192.0.2.20"]
                del there.policies[own]
                # (Three the gateway refuses end the round early.)
                self.cluster += [self.record(f"v{n}", "all", f"z{n}", "AAAA", [f"2001:db8::{n}"]) for n in (1, 2, 3)]
                with self.assertRaises(push.Failed):
                    self.round("unifi", server, DNS_STATE=state)
                self.assertEqual(len([p for p in there.policies.values() if p.get("ipv4Address") == "192.0.2.20"]), 1)
                self.cluster = [r for r in whole if r["metadata"]["name"] != "nas"]
                self.round("unifi", server, DNS_STATE=state)
                self.assertEqual([p for p in there.policies.values() if p.get("ipv4Address") == "192.0.2.20"], [])

    def test_a_policy_made_in_the_place_of_its_own_is_left(self):
        there = UniFi()
        server = self.unifi(there)
        self.round("unifi", server)
        (own,) = [at for at, p in there.policies.items() if p.get("ipv4Address") == "192.0.2.20"]
        # The owner takes it away by hand and makes the same one.
        there.policies["mine"] = {**there.policies.pop(own), "id": "mine"}
        self.cluster = [r for r in self.cluster if r["metadata"]["name"] != "nas"]
        for _ in range(2):
            self.round("unifi", server)
        self.assertIn("mine", there.policies)
        self.assertEqual(len([s for s in self.said if "its own is not known" in s]), 1, self.said)

    def test_remove_takes_back_all_it_made_and_nothing_else(self):
        there = UniFi()
        server = self.unifi(there)
        before = dict(there.policies)
        self.round("unifi", server, DNS_DHCP_NETWORK="Home")
        self.assertGreater(len(there.policies), len(before))
        # (The cluster need not be there any more.)
        self.cluster = None
        self.round("unifi", server, DNS_DHCP_NETWORK="Home", DNS_REMOVE="true")
        self.assertEqual(there.policies, before)
        (home,) = [n for n in there.networks.values() if n["name"] == "Home"]
        self.assertNotIn("dnsServerIpAddressesOverride", home["ipv4Configuration"]["dhcpConfiguration"])
        puts = len(there.puts)
        self.round("unifi", server, DNS_REMOVE="true")
        self.assertEqual(len(there.puts), puts)

    def test_a_password_goes_over_plain_http_only_where_that_is_said(self):
        server = serve(self, AdGuard())
        with self.assertRaisesRegex(push.Failed, "plain: true"):
            self.round("adguard", server, DNS_PLAIN="false")
        self.assertEqual(server.asked, [])

    def test_the_key_goes_to_the_pinned_gateway_only(self):
        there = UniFi()
        server = self.unifi(there)
        with self.assertRaisesRegex(push.Failed, "not the pinned one"):
            self.round("unifi", server, DNS_PIN="0" * 64)
        self.assertEqual(server.asked, [])
        with self.assertRaisesRegex(push.Failed, "needs a pin"):
            self.round("unifi", server, DNS_PIN="")
        # (With no pin, a certificate has to be one this machine trusts.)
        with self.assertRaisesRegex(push.Failed, "certificate verify failed"):
            self.round("adguard", server, DNS_URL=f"https://127.0.0.1:{server.server_port}")
        self.assertEqual(server.asked, [])


if __name__ == "__main__":
    unittest.main()
