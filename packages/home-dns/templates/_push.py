"""Keeps a house's own DNS server in step with the names a kith cluster answers.

It runs in a pod (workload.yaml), reads kith as the Identity the pod has, and writes to one server:
AdGuard Home (its rewrites), Technitium (records of a zone it has) or a UniFi gateway (DNS policies
of its published local API, and the DNS servers its DHCP hands out). The standard library only.

What it may do to that server:
- It changes only what it made. What it is about to make is written to STATE first, so that a stop
  between the two leaves nothing it does not know of. None of these servers has a place for a mark on
  each record, so STATE is the only word on that: without it, all that is there is the owner's.
- A name that somebody else's record has is left alone, and said.
- A read that fails, or a cluster with no node that serves these names, changes nothing.
- When more than SHRINK percent of what it made is to go at once, it stops and says so.
- With REMOVE it wants no name at all: what it made goes, and what the DHCP handed out before is back.
"""

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import ssl
import sys
import time
import urllib.parse

TYPES = ("A", "AAAA", "CNAME")


class Failed(Exception):
    """Why a round ended: said in the log, and nothing more is changed."""


def one_form(record):
    """A record with its value in the one way it is compared in: an address may be written in several."""
    name, kind, value = record
    value = str(value).lower().rstrip(".")
    try:
        value = str(ipaddress.ip_address(value)) if kind in ("A", "AAAA") else value
    except ValueError:
        pass
    return name.lower().rstrip("."), kind, value


def found_in(entries):
    """What a server has, as {record: [what it is called there]}: two that say the same are two."""
    found = {}
    for record, at in entries:
        found.setdefault(one_form(record), []).append(at)
    return found


def say(text):
    print(text, flush=True)


# ---- Asking ----


class Server:
    """One HTTP server. `pin`: the SHA-256 of its certificate, which then is all that is asked of it."""

    def __init__(self, url, headers=None, pin="", context=None, name=None):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise Failed(f"{url} is no http:// or https:// address")
        self.parts, self.headers, self.name = parts, headers or {}, name
        self.pin = pin.replace(":", "").lower()
        if self.pin and (parts.scheme != "https" or len(self.pin) != 64):
            raise Failed("a pin is the 64 hex digits of a certificate's SHA-256, for an https:// address")
        self.context = context
        if parts.scheme == "https" and context is None:
            self.context = ssl.create_default_context()
            if self.pin:
                self.context.check_hostname = False
                self.context.verify_mode = ssl.CERT_NONE

    def _connect(self):
        host, port = self.parts.hostname, self.parts.port
        if self.parts.scheme == "http":
            return http.client.HTTPConnection(host, port or 80, timeout=20)
        connection = http.client.HTTPSConnection(host, port or 443, timeout=20, context=self.context)
        if self.name:
            # (kith's nodes are all `kith` to a client, whatever address they are called at.)
            plain = http.client.HTTPConnection(host, port or 443, timeout=20)
            plain.connect()
            connection.sock = self.context.wrap_socket(plain.sock, server_hostname=self.name)
        else:
            connection.connect()
        if self.pin:
            # (Before a byte of the request, which has the key in it.)
            shown = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
            if shown != self.pin:
                connection.close()
                raise Failed(f"{host} shows a certificate whose SHA-256 is {shown}, not the pinned one")
        return connection

    def ask(self, method, path, body=None, form=None):
        """The JSON it answers, or None for an empty answer. No redirect is followed: a key goes nowhere else."""
        headers, data = dict(self.headers), None
        if form is not None:
            headers["Content-Type"], data = "application/x-www-form-urlencoded", urllib.parse.urlencode(form)
        elif body is not None:
            headers["Content-Type"], data = "application/json", json.dumps(body)
        what = f"{method} {self.parts.hostname}{path.split('?')[0]}"
        connection = None
        try:
            connection = self._connect()
            connection.request(method, self.parts.path.rstrip("/") + path, data, headers)
            answer = connection.getresponse()
            text = answer.read(64 << 20)
        except (OSError, http.client.HTTPException) as e:
            raise Failed(f"{what}: {e}") from None
        finally:
            if connection:
                connection.close()
        if not 200 <= answer.status < 300:
            raise Failed(f"{what}: answered {answer.status}: {text[:200].decode(errors='replace')}")
        if not text.strip():
            return None
        try:
            return json.loads(text)
        except ValueError:
            # (AdGuard Home says OK in words.)
            return None


# ---- What kith answers ----


def kith(identity):
    """This pod's way to a control node: its files are made again every hour, so they are read each round."""
    path = lambda name: os.path.join(identity, name)
    try:
        with open(path("address")) as f:
            address = f.read().strip()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(path("ca.crt"))
        context.load_cert_chain(path("tls.crt"), path("tls.key"))
    except (OSError, ssl.SSLError) as e:
        raise Failed(f"this pod has no Identity yet: {e}") from None
    return Server(f"https://{address}", context=context, name="kith")


def listed(server, kind):
    answer = server.ask("GET", f"/v1/resources?kind={kind}")
    if not isinstance(answer, list):
        raise Failed(f"kith did not answer with a list of {kind}s")
    return answer


def lan(node):
    """A Node's IPv4 address on the LAN, if it is there and has one."""
    status = node.get("status") or {}
    if status.get("state") == "unreachable":
        return None
    for at in (status.get("lan"), status.get("address")):
        try:
            address = ipaddress.ip_address(str(at).rsplit(":", 1)[0].strip("[]"))
        except ValueError:
            continue
        if address.version == 4 and not (address.is_loopback or address.is_link_local or address.is_unspecified):
            return str(address)
    return None


def under(name, domains):
    return any(name == domain or name.endswith("." + domain) for domain in domains)


def wanted(server, domains):
    """The records there should be as {(name, type, value)}, and the DNS nodes' addresses."""
    nodes = listed(server, "Node")
    serving = lambda what: sorted(
        {at for node in nodes if what(((node.get("status") or {}).get("serves")) or {}) and (at := lan(node))},
        key=ipaddress.ip_address,
    )
    ingress = serving(lambda serves: serves.get("ingress") is True)
    want, named = set(), set()
    # (A zone for some clients only is not for everyone who asks the house's server.)
    zones = {
        zone["metadata"]["name"]: zone["spec"]["domain"].lower().rstrip(".")
        for zone in listed(server, "DNSZone")
        if not zone["spec"].get("clients")
    }
    for record in listed(server, "DNSRecord"):
        spec, status = record["spec"], record.get("status") or {}
        domain = zones.get(spec["zone"])
        if domain is None or status.get("state") != "served" or spec["type"] not in TYPES:
            continue
        name = domain if spec["name"] == "@" else f"{spec['name'].lower()}.{domain}"
        named.add(name)
        want |= {one_form((name, spec["type"], value)) for value in spec["values"]}
    hosts = set()
    for service in listed(server, "Service"):
        host = ((service["spec"].get("expose")) or {}).get("host")
        status = service.get("status")
        # (Two Services that claim one host: the leader says which one is refused.)
        if host and status and (status.get("expose") or {}).get("state") != "refused":
            hosts.add(host.lower().rstrip("."))
    # (A DNSRecord of an exposed host's name is what kith answers for it.)
    hosts = {host for host in hosts - named if under(host, domains)}
    if hosts and not ingress:
        raise Failed("no node that serves ingress has a LAN address now: nothing is changed")
    want |= {(host, "A", at) for host in hosts for at in ingress}
    return {record for record in want if under(record[0], domains)}, serving(lambda serves: serves.get("dns") == 53)


# ---- The servers ----


class AdGuard:
    """Its rewrites: a name and an answer, which is an address or another name."""

    def __init__(self, env):
        user = base64.b64encode(f"{env['DNS_USER']}:{env['DNS_PASSWORD']}".encode()).decode()
        self.server = Server(env["DNS_URL"], {"Authorization": f"Basic {user}"}, env.get("DNS_PIN", ""))

    @staticmethod
    def _kind(answer):
        try:
            return "A" if ipaddress.ip_address(answer).version == 4 else "AAAA"
        except ValueError:
            return "CNAME"

    def records(self):
        entries = self.server.ask("GET", "/control/rewrite/list")
        if entries is None:
            entries = []
        if not isinstance(entries, list):
            raise Failed("AdGuard Home did not answer with its rewrites")
        return found_in(((e["domain"], self._kind(e["answer"]), e["answer"]), e) for e in entries)

    def add(self, record):
        self.server.ask("POST", "/control/rewrite/add", {"domain": record[0], "answer": record[2]})

    def remove(self, record, at):
        # (It takes an entry as it wrote it.)
        self.server.ask("POST", "/control/rewrite/delete", {"domain": at["domain"], "answer": at["answer"]})


class Technitium:
    """Records of the primary zones it has. It makes no zone."""

    FIELD = {"A": "ipAddress", "AAAA": "ipAddress", "CNAME": "cname"}

    def __init__(self, env):
        self.server = Server(env["DNS_URL"], {"Authorization": f"Bearer {env['DNS_TOKEN']}"}, env.get("DNS_PIN", ""))
        self.ttl, self.zones = env.get("DNS_TTL", "300"), names(env.get("DNS_ZONES") or env["DNS_DOMAINS"])

    def _ask(self, call, **said):
        answer = self.server.ask("POST", f"/api/zones/records/{call}", form=said)
        # (It answers 200 to what it refuses, and says so inside.)
        if not isinstance(answer, dict) or answer.get("status") != "ok":
            why = answer.get("errorMessage") if isinstance(answer, dict) else "no answer in JSON"
            raise Failed(f"Technitium: {call} {said['domain']}: {why}")
        return answer["response"]

    def _zone(self, name):
        zone = max((zone for zone in self.zones if under(name, [zone])), key=len, default=None)
        if zone is None:
            raise Failed(f"{name} is in none of Technitium's zones {', '.join(self.zones)}")
        return zone

    def records(self):
        entries = []
        for zone in self.zones:
            for entry in self._ask("get", domain=zone, zone=zone, listZone="true")["records"]:
                if entry["type"] in self.FIELD:
                    value = entry["rData"][self.FIELD[entry["type"]]]
                    entries.append(((entry["name"], entry["type"], value), None))
        # (It keeps no two that say the same; one of a zone inside another is read with both.)
        return {record: at[:1] for record, at in found_in(entries).items()}

    def _said(self, record):
        name, kind, value = record
        return {"domain": name, "zone": self._zone(name), "type": kind, self.FIELD[kind]: value}

    def add(self, record):
        self._ask("add", **self._said(record), ttl=self.ttl, comments="kith")

    def remove(self, record, _):
        self._ask("delete", **self._said(record))


class UniFi:
    """DNS policies, by the gateway's published local API (Network 10.1's specification)."""

    KINDS = {"A": ("A_RECORD", "ipv4Address"), "AAAA": ("AAAA_RECORD", "ipv6Address"), "CNAME": ("CNAME_RECORD", "targetDomain")}

    def __init__(self, env):
        if not env.get("DNS_PIN"):
            raise Failed("a UniFi gateway needs a pin: its certificate is its own, and the key can do all its maker may")
        url = env["DNS_URL"].rstrip("/") + "/proxy/network/integration/v1"
        self.server = Server(url, {"X-API-KEY": env["DNS_TOKEN"], "Accept": "application/json"}, env["DNS_PIN"])
        self.site, self.ttl, self.at = env.get("DNS_SITE", "default"), int(env.get("DNS_TTL", "300")), None

    def _all(self, path):
        found = []
        while True:
            page = self.server.ask("GET", f"{path}?offset={len(found)}&limit=200")
            if not isinstance(page, dict) or not isinstance(page.get("data"), list):
                raise Failed(f"the gateway did not answer {path} with a page")
            found += page["data"]
            if not page["data"] or len(found) >= page["totalCount"]:
                return found

    def _site(self):
        if self.at is None:
            sites = [s["id"] for s in self._all("/sites") if self.site in (s["internalReference"], s["name"], s["id"])]
            if len(sites) != 1:
                raise Failed(f"the gateway has {len(sites)} sites called {self.site}")
            self.at = f"/sites/{sites[0]}"
        return self.at

    def records(self):
        entries = []
        kinds = {said: (kind, field) for kind, (said, field) in self.KINDS.items()}
        for policy in self._all(self._site() + "/dns/policies"):
            if policy["type"] in kinds:
                kind, field = kinds[policy["type"]]
                entries.append(((policy["domain"], kind, policy[field]), policy["id"]))
        return found_in(entries)

    def add(self, record):
        name, kind, value = record
        if name.startswith("*."):
            raise Failed("a UniFi gateway has no wildcard names")
        said, field = self.KINDS[kind]
        policy = {"type": said, "enabled": True, "domain": name, field: value, "ttlSeconds": self.ttl}
        made = self.server.ask("POST", self._site() + "/dns/policies", policy)
        return made.get("id") if isinstance(made, dict) else None

    def remove(self, _, at):
        self.server.ask("DELETE", f"{self._site()}/dns/policies/{at}")

    def _network(self, network):
        """Where `network` is, all of it, and the part of that which says what its DHCP hands out."""
        at = [n["id"] for n in self._all(self._site() + "/networks") if n["name"] == network]
        if len(at) != 1:
            raise Failed(f"the gateway has {len(at)} networks called {network}")
        path = f"{self._site()}/networks/{at[0]}"
        whole = self.server.ask("GET", path)
        dhcp = ((whole or {}).get("ipv4Configuration") or {}).get("dhcpConfiguration") or {}
        if dhcp.get("mode") != "SERVER":
            raise Failed(f"the gateway is not the DHCP server of {network}")
        return path, whole, dhcp

    def _put(self, path, whole):
        # (A PUT replaces the network: all that was read goes back, but for the two fields it does not take.)
        self.server.ask("PUT", path, {k: v for k, v in whole.items() if k not in ("id", "metadata")})

    def dhcp(self, network, servers, state):
        """The DNS servers the DHCP of `network` hands out: kith's nodes, then the gateway itself."""
        path, whole, dhcp = self._network(network)
        v4 = whole["ipv4Configuration"]
        # (Four at most. The gateway last, so that a house with every node down still finds other names.)
        want = [at for at in servers if at != v4["hostIpAddress"]][:3] + [v4["hostIpAddress"]]
        now = dhcp.get("dnsServerIpAddressesOverride")
        if now == want:
            return
        before = state.data.setdefault("dhcp", {})
        if network not in before:
            before[network] = now
            state.write()
        say(f"{network}: DHCP hands out {', '.join(want)} (before: {', '.join(now or ['the gateway'])})")
        dhcp["dnsServerIpAddressesOverride"] = want
        self._put(path, whole)

    def dhcp_back(self, state):
        """What the DHCP of each network handed out before this changed it."""
        for network, before in list((state.data.get("dhcp") or {}).items()):
            path, whole, dhcp = self._network(network)
            if dhcp.get("dnsServerIpAddressesOverride") != before:
                dhcp["dnsServerIpAddressesOverride"] = before
                if before is None:
                    del dhcp["dnsServerIpAddressesOverride"]
                self._put(path, whole)
                say(f"{network}: DHCP hands out {', '.join(before or ['the gateway'])} again")
            del state.data["dhcp"][network]
            state.write()


SERVERS = {"adguard": AdGuard, "technitium": Technitium, "unifi": UniFi}


# ---- What it made ----


class State:
    """The records this made, in a file: replaced as a whole, and on the disk before it is acted on."""

    def __init__(self, path):
        self.path, self.data = path, {"records": []}
        try:
            with open(path) as f:
                self.data = json.load(f)
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as e:
            raise Failed(f"what it made cannot be read, so nothing is changed: {path}: {e}") from None

    @property
    def made(self):
        return {one_form(record) for record in self.data["records"]}

    @property
    def called(self):
        """What the server calls a record it made, where it said so."""
        return self.data.setdefault("called", {})

    def write(self, records=None):
        if records is not None:
            self.data["records"] = sorted(records)
            names = {" ".join(record) for record in records}
            self.data["called"] = {name: at for name, at in self.called.items() if name in names}
        try:
            with open(self.path + ".new", "w") as f:
                json.dump(self.data, f, indent=1)
                f.flush()
                os.fsync(f.fileno())
            os.replace(self.path + ".new", self.path)
            at = os.open(os.path.dirname(self.path) or ".", os.O_RDONLY)
            os.fsync(at)
            os.close(at)
        except OSError as e:
            raise Failed(f"what it makes cannot be written down, so nothing is changed: {e}") from None


def step(want, server, state, shrink, said):
    """One round: the difference between what should be there and what is, of what it made."""
    there = server.records()
    made = state.made
    foreign = {name for name, kind, value in there if (name, kind, value) not in made}
    clash = {record for record in want - there.keys() if record[0] in foreign}
    for name in sorted({record[0] for record in clash} - said):
        say(f"{name} has a record there that this did not make: left as it is")
    said.clear()
    said |= {record[0] for record in clash}
    new = want - there.keys() - clash
    gone = (made - want) & there.keys()
    if len(gone) > 3 and len(gone) * 100 > shrink * len(made):
        raise Failed(
            f"{len(gone)} of the {len(made)} records it made would go at once: nothing is changed. If that is meant, "
            "set shrink to 100, and back once they are gone"
        )
    if new:
        # (What the server called one that is gone from it says nothing of the one made now.)
        for record in new:
            state.called.pop(" ".join(record), None)
        state.write(made | new)
    # (A CNAME has its name to itself: one that goes, or gives way, goes first.)
    first = {record for record in gone if any(record[0] == n[0] and "CNAME" in (record[1], n[1]) for n in new)}
    todo = [(True, record) for record in sorted(first)]
    todo += [(False, record) for record in sorted(new)]
    todo += [(True, record) for record in sorted(gone - first)]
    failed, left = [], set()
    for removes, record in todo:
        try:
            if removes:
                same, own = there[record], state.called.get(" ".join(record))
                if own not in same:
                    # (Somebody took its own away and made one that says the same; or which of them is its own was
                    # never written down, and then a single one is.)
                    if own is not None or len(same) > 1:
                        say(f"{' '.join(record)}: which record there is its own is not known: left as it is")
                        continue
                    own = same[0]
                server.remove(record, own)
            elif at := server.add(record):
                # (At once: a round that stops at the next record would else forget it.)
                state.called[" ".join(record)] = at
                state.write()
            say(f"{'removed' if removes else 'added'} {' '.join(record)}")
        except Failed as e:
            # (One it will not take does not keep the others out; a server that takes none is left alone.)
            failed.append(f"{' '.join(record)}: {e}")
            left |= {record} if removes else set()
            if len(failed) == 3:
                raise Failed("; ".join(failed)) from None
    # (What is wanted and its own, there or just asked for, and what did not go. A record of somebody else's that
    # says the same as one of these stays theirs.)
    kept = (made | new) & want | left
    if kept != state.made:
        state.write(kept)
    if failed:
        raise Failed("; ".join(failed))


def names(text):
    return sorted({name.lower().strip(".") for name in text.replace(",", " ").split()})


def round_of(env, said):
    if urllib.parse.urlsplit(env["DNS_URL"]).scheme == "http" and env.get("DNS_PLAIN") != "true":
        raise Failed("over http:// the password can be read by anybody on the way: use https://, or say plain: true")
    if env.get("DNS_REMOVE") == "true":
        server, state = SERVERS[env["DNS_KIND"]](env), State(env.get("DNS_STATE", "/state/made.json"))
        step(set(), server, state, 100, said)
        if isinstance(server, UniFi):
            server.dhcp_back(state)
        return
    domains = names(env["DNS_DOMAINS"])
    if not domains:
        raise Failed("no domain is named, so no name is its to write")
    want, servers = wanted(kith(env.get("KITH_IDENTITY", "/run/kith/identity")), domains)
    server, state = SERVERS[env["DNS_KIND"]](env), State(env.get("DNS_STATE", "/state/made.json"))
    step(want, server, state, int(env.get("DNS_SHRINK", "50")), said)
    network = env.get("DNS_DHCP_NETWORK")
    if network:
        if not isinstance(server, UniFi):
            raise Failed("only a UniFi gateway's DHCP can be told")
        if not servers:
            raise Failed(f"no node answers DNS on port 53 now: the DHCP of {network} is left as it is")
        server.dhcp(network, servers, state)


def main(env):
    every, failures, said, last = int(env.get("DNS_EVERY", "30")), 0, set(), None
    while True:
        try:
            round_of(env, said)
            if last is not None or failures:
                say("in step again")
            failures, last = 0, None
        except (Failed, AttributeError, KeyError, TypeError, ValueError) as e:
            failures += 1
            why = str(e) if isinstance(e, Failed) else f"an answer of another shape than it knows: {e!r}"
            if why != last:
                say(f"not in step: {why}")
            last = why
        time.sleep(min(every * 2 ** min(failures, 4), 600))


if __name__ == "__main__":
    sys.exit(main(os.environ))
