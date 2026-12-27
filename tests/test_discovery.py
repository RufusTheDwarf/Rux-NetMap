"""Parsing of what devices send, then exchanges with real sockets on the loopback interface."""
from __future__ import annotations

import base64
import logging
import random
import socket
import ssl
import struct
import subprocess
import threading
from contextlib import contextmanager
from shutil import which
from unittest.mock import Mock

import pytest

import certificates
from fakes import ETH, IP, FakeNet
from ruxnetmap.core.journal import Issues
from ruxnetmap.core.model import HostRecord, PortState, ServiceFact
from ruxnetmap.core.tasks import Cancel, RateLimiter
from ruxnetmap.discovery import hosts, multicast, names, path, services
from ruxnetmap.discovery.context import Context
from ruxnetmap.discovery.x509 import CertificateError, describe
from ruxnetmap.net import dnswire
from ruxnetmap.net.base import Echo, Interface
from ruxnetmap.scope.plan import Guard, Options, ScanPlan, Scope, ScopeEntry
from ruxnetmap.scope.targets import AddressSet


def context(net=None, targets="192.168.42.0/24", interface=ETH, **options):
    net = net or FakeNet()
    plan = ScanPlan("quick", AddressSet.of(*targets.split()), Options(**options), interface)
    cancel = Cancel()
    logger = logging.getLogger("test")
    return Context(interface, plan.options, net, Guard(plan, net, cancel), RateLimiter(0, cancel), cancel,
                   Issues(logger), logger, plan, Scope(tuple(ScopeEntry.parse(t) for t in targets.split())))


def loopback(**options):
    """Real sockets, addressed to this process only."""
    return context(FakeNet(ETH), "127.0.0.0/8", None, timeout_ms=1500, **options)


@contextmanager
def server(*conversations):
    """Each conversation handles one accepted connection, in order. The last one repeats."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.02)      # Closing the socket does not wake a thread that waits in accept().
    stop = threading.Event()

    def serve():
        number = 0
        while not stop.is_set():
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            client.settimeout(3)
            with client:
                try:
                    conversations[min(number, len(conversations) - 1)](client)
                except OSError:
                    pass
            number += 1

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(5)
        listener.close()


def facts(record, attribute):
    return [f.value for f in record.facts if f.attribute == attribute]


# DNS wire format

def test_dns_question_and_answer_round_trip():
    packet = dnswire.query("nas.lab.test", dnswire.A, 0x1234, recursive=True)
    asked = dnswire.decode(packet)
    assert (asked.ident, asked.response, asked.questions) == (0x1234, False, [("nas.lab.test", dnswire.A)])
    reply = (struct.pack("!6H", 0x1234, 0x8180, 1, 2, 0, 0) + packet[12:] + b"\xc0\x0c"
             + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([192, 168, 42, 9])
             + b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + IP("fd00::9").packed)
    message = dnswire.decode(reply)
    assert message.response and message.rcode == 0
    assert [str(r.value) for r in message.records] == ["192.168.42.9", "fd00::9"]


def test_dns_instance_names_keep_their_dots_and_spaces():
    name = "Office\\. 2nd floor._ipp._tcp.local"
    assert dnswire.read_name(dnswire.encode_name(name), 0)[0] == name


@pytest.mark.parametrize("packet", [
    b"", b"\0" * 11, struct.pack("!6H", 1, 0x8000, 0, 5, 0, 0),
    struct.pack("!6H", 1, 0x8000, 1, 0, 0, 0) + b"\xc0\x0c\0\x01\0\x01",             # name that points to itself
    struct.pack("!6H", 1, 0x8000, 1, 0, 0, 0) + b"\x3fabc",
    struct.pack("!6H", 1, 0x8000, 0, 1, 0, 0) + b"\0" + struct.pack("!HHIH", 1, 1, 0, 400) + b"abcd",
])
def test_malformed_dns_is_refused(packet):
    with pytest.raises(dnswire.DnsError):
        dnswire.decode(packet)


def test_random_dns_never_escapes_the_parser():
    source = random.Random(7)
    valid = dnswire.query("a.b.local", dnswire.PTR, 9)
    for _ in range(4000):
        data = bytearray(valid + source.randbytes(source.randrange(60)))
        for _ in range(source.randrange(6)):
            data[source.randrange(len(data))] = source.randrange(256)
        try:
            dnswire.decode(bytes(data))
        except dnswire.DnsError:
            pass


# Certificates

def test_certificate_fields_are_read_without_verification():
    found = describe(base64.b64decode(certificates.RSA))
    assert found["subject"] == "C=CH, O=Rux Lab, CN=web-01.lab.test" and found["common_name"] == "web-01.lab.test"
    assert found["names"] == ["web-01.lab.test", "intranet.lab.test", "192.168.60.10"]
    assert (found["key"], found["bits"], found["signature"]) == ("RSA", 2048, "sha256WithRSAEncryption")
    assert found["self_signed"] and found["not_after"] > found["not_before"] and len(found["sha256"]) == 64
    other = describe(base64.b64decode(certificates.EC))
    assert (other["key"], other["bits"], other["signature"]) == ("EC P-256", 256, "ecdsa-with-SHA384")
    assert other["common_name"] == "Büro ☃"


def test_damaged_certificates_are_refused():
    der = base64.b64decode(certificates.RSA)
    source = random.Random(3)
    for data in (b"", b"\x30", der[:200], b"\x30\x84\xff\xff\xff\xff" + der, b"\0" * 70_000):
        with pytest.raises(CertificateError):
            describe(data)
    for _ in range(3000):
        broken = bytearray(der)
        for _ in range(source.randrange(1, 5)):
            broken[source.randrange(len(broken))] = source.randrange(256)
        try:
            describe(bytes(broken))
        except CertificateError:
            pass


# NetBIOS, SSDP and mDNS

def netbios_reply(ident, entries, mac="001132aabbcc"):
    body = bytes([len(entries)]) + b"".join(n.encode().ljust(15) + bytes([s, g, 0]) for n, s, g in entries)
    body += bytes.fromhex(mac) + bytes(40)
    question = names.netbios_query(ident)[12:46]
    header = struct.pack("!6H", ident, 0x8400, 0, 1, 0, 0)
    return header + question + struct.pack("!HHIH", 0x21, 1, 0, len(body)) + body


def test_netbios_node_status():
    found, mac = names.netbios_answer(netbios_reply(77, [("NAS-01", 0, 4), ("LAB", 0, 0x84)]), 77)
    assert found == [("NAS-01", 0, False), ("LAB", 0, True)] and mac == "00:11:32:AA:BB:CC"
    for data, ident in ((netbios_reply(77, [("A", 0, 4)]), 78), (netbios_reply(77, [("A", 0, 4)])[:70], 77)):
        with pytest.raises((ValueError, struct.error)):
            names.netbios_answer(data, ident)


def test_ssdp_headers_and_locations():
    answer = b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLocation: http://192.168.42.9:5000/desc.xml\r\nX\r\n\r\n"
    assert multicast.ssdp_headers(answer) == {"st": "upnp:rootdevice",
                                              "location": "http://192.168.42.9:5000/desc.xml"}
    assert multicast.ssdp_headers(b"NOTIFY * HTTP/1.1\r\nST: x\r\n\r\n") == {}
    assert multicast.safe_location("http://192.168.42.9:5000/desc.xml?a=1", IP("192.168.42.9")) == \
        (5000, "/desc.xml?a=1")


@pytest.mark.parametrize("location", [
    "http://192.168.42.10/x", "https://192.168.42.9/x", "file:///etc/passwd", "http://localhost/x",
    "http://user:pw@192.168.42.9/", "http://192.168.42.9/a\r\nHost: b", "http://192.168.42.9:99999/", "",
    "http://192.168.42.9/" + "a" * 2000, "http://[::1/", "gopher://192.168.42.9/x"])
def test_a_device_cannot_redirect_the_description_request(location):
    assert multicast.safe_location(location, IP("192.168.42.9")) is None


def record(name, kind, value):
    return dnswire.Record(name, kind, 120, value)


def test_mdns_records_become_evidence():
    printer = "Desk._ipp._tcp.local"
    host = multicast._describe(context(), IP("192.168.42.9"), [
        record("_ipp._tcp.local", dnswire.PTR, printer), record(printer, dnswire.SRV, (0, 0, 631, "lj.local")),
        record(printer, dnswire.TXT, (b"ty=LaserJet M404", b"usb_MFG=HP")),
        record("lj.local", dnswire.A, IP("192.168.42.9")), record("other.local", dnswire.A, IP("192.168.42.8"))])
    assert facts(host, "hostname") == ["lj.local"] and facts(host, "mdns.service") == ["_ipp._tcp"]
    assert facts(host, "model") == ["LaserJet M404"] and facts(host, "vendor") == ["HP"]


def test_mdns_icon_hint_is_not_a_model():
    """File servers announce an old Apple model to choose their icon in the Finder."""
    def announce(service, *texts):
        name = f"box.{service}.local"
        return multicast._describe(context(), IP("192.168.42.9"), [
            record(f"{service}.local", dnswire.PTR, name), record(name, dnswire.TXT, texts)])
    assert facts(announce("_device-info._tcp", b"model=Xserve"), "model") == []
    assert facts(announce("_device-info._tcp", b"model=MacBookPro18,3"), "model") == ["MacBookPro18,3"]
    assert facts(announce("_http._tcp", b"model=page"), "model") == []
    assert facts(announce("_http._tcp", b"vendor=Synology", b"model=DS920+"), "model") == ["DS920+"]


def test_macos_version_follows_darwin():
    assert [multicast._macos(n) for n in (19, 20, 24, 25)] == ["10.15", "11", "15", "26"]


# Host discovery

def test_on_link_hosts_are_resolved_before_any_ping():
    net = FakeNet()
    net.macs, net.echoes = {"192.168.42.5": "00:11:32:AA:BB:CC"}, {"192.168.42.5": 0.8}
    ctx = context(net)
    found = hosts.probe(ctx, IP("192.168.42.5"))
    assert (found.state, found.reason, found.latency_ms) == ("up", "echo-reply", 0.8)
    assert found.mac == "00:11:32:AA:BB:CC"
    net.calls.clear()
    silent = hosts.probe(ctx, IP("192.168.42.6"))
    assert silent.state == "down" and net.calls == [("arp", "192.168.42.6")]


def test_a_host_that_only_answers_address_resolution_is_present():
    net = FakeNet()
    net.macs = {"192.168.42.5": "00:11:32:AA:BB:CC"}
    assert (hosts.probe(context(net), IP("192.168.42.5")).reason) == "arp-reply"


def test_a_resolution_that_failed_proves_no_absence():
    net = FakeNet()
    net.resolve, net.echoes = Mock(side_effect=OSError(1168, "Element not found")), {"192.168.42.5": 0.8}
    ctx = context(net)
    assert hosts.probe(ctx, IP("192.168.42.5")).reason == "echo-reply"
    assert "Element not found" in str(ctx.issues.messages()[0])


def test_two_answers_for_one_address_are_a_conflict():
    net = FakeNet()
    net.macs = {"192.168.42.5": ("00:11:32:AA:BB:CC", "00:11:32:AA:BB:CD")}
    assert facts(hosts.probe(context(net), IP("192.168.42.5")), "arp.conflict") == [
        "00:11:32:AA:BB:CC", "00:11:32:AA:BB:CD"]


def test_a_delayed_neighbour_check_is_awaited():
    net = FakeNet()
    net.resolves_directly = False
    states = iter(["delay", "delay", "reachable"])
    net.neighbors = lambda: (net.learn("192.168.42.5", "00:11:32:AA:BB:CC", next(states, "reachable")),
                             tuple(net.table[-1:]))[1]
    records = {IP("192.168.42.5"): HostRecord(IP("192.168.42.5"), state="down")}
    hosts.settle(context(net), records)
    assert records[IP("192.168.42.5")].state == "up"


def test_ipv6_subnets_are_not_enumerated():
    v6 = Interface(9, "eth6", "v6", mac="00:50:56:00:00:21", addresses=(), up=True)
    net = FakeNet(v6)
    net.nodes = [IP("fd00::7"), IP("fd00:1::7")]
    net.learn("fd00::9", "00:11:32:AA:BB:CC")
    ctx = context(net, "fd00::/64", v6)
    assert ctx.plan.count == 0 and hosts.ipv6_candidates(ctx) == [IP("fd00::7"), IP("fd00::9")]


def test_route_observation_keeps_silent_hops():
    net = FakeNet()
    answers = {1: Echo("expired", IP("192.168.42.1"), 1.0), 2: None, 3: Echo("reply", IP("10.9.0.5"), 3.0)}
    net.echo = lambda ip, timeout, *, ttl=64, **_: answers.get(ttl)
    found = path.trace(context(net, "192.168.42.0/24 10.9.0.0/24"), IP("10.9.0.5"))
    assert [(h.ttl, h.ip) for h in found] == [(1, "192.168.42.1"), (2, None), (3, "10.9.0.5")]
    answers.pop(3)
    assert [h.ttl for h in path.trace(context(net, "192.168.42.0/24 10.9.0.0/24"), IP("10.9.0.5"))] == [1]


def test_private_addresses_are_never_sent_to_a_public_resolver(monkeypatch):
    nic = Interface(7, "eth-test", "Test", mac=ETH.mac, addresses=ETH.addresses, dns=(IP("9.9.9.9"),))
    ctx = context(FakeNet(nic), interface=nic)
    monkeypatch.setattr(Context, "udp", lambda *_, **__: pytest.fail("a question left the computer"))
    names.reverse(ctx, [HostRecord(IP("192.168.42.5"))])
    assert any("9.9.9.9 is not asked" in str(m) for m in ctx.issues.messages())


# Native service checks, on loopback

def opened(port, name=""):
    record = HostRecord(IP("127.0.0.1"))
    record.services.append(ServiceFact("tcp", port, PortState.OPEN, "tcp", "connect", 25, "", name=name))
    return record


def test_connection_states():
    with server(lambda s: None) as port:
        assert services.connect_state(loopback(), IP("127.0.0.1"), port)[0] is PortState.OPEN
    with socket.socket() as idle:      # Bound without listening, so no other test can take this port.
        idle.bind(("127.0.0.1", 0))
        assert services.connect_state(loopback(), IP("127.0.0.1"), idle.getsockname()[1])[0] is PortState.CLOSED


def test_scan_records_what_was_tested():
    with server(lambda s: None) as port:
        host = HostRecord(IP("127.0.0.1"))
        closed = 1 if port != 1 else 2
        services.scan(loopback(), [host], (closed, port))
    assert [s.port for s in host.services] == [port]
    assert host.ports == {"tcp": f"{closed},{port}", "tcp.rest": "closed"}


def test_http_title_server_and_realm():
    page = (b"HTTP/1.1 401 Unauthorized\r\nServer: nginx/1.24.0 (Ubuntu)\r\nTransfer-Encoding: chunked\r\n"
            b'WWW-Authenticate: Basic realm="Lab &\x07 co"\r\n\r\n1c\r\n<title>Lab &amp; co</title>  \r\n0\r\n\r\n')
    with server(lambda s: (s.recv(2000), s.sendall(page))) as port:
        host = opened(port, "http")
        services.identify(loopback(identify=True), [host])
    service, = host.services
    assert (service.product, service.version, service.cpe) == ("nginx", "1.24.0", ("cpe:/a:f5:nginx:1.24.0",))
    assert service.details["http_title"] == "Lab & co" and service.details["http_realm"] == "Lab & co"
    assert service.details["http_status"] == 401 and service.details["http_auth"] == "basic"


def test_a_real_exchange_wins_over_a_signature():
    with server(lambda s: (s.recv(2000), s.sendall(b"HTTP/1.0 200 OK\r\nServer: App\r\n\r\n"))) as port:
        host = opened(port, "http")
        host.services[0].score, host.services[0].name = 95, "nagios-nsca"
        services._http(loopback(), host, host.services[0], None)
    assert host.services[0].name == "http" and host.services[0].details["other_identification"] == "nagios-nsca"


def ssh_server(weak):
    lists = [b"curve25519-sha256" + weak, b"ssh-ed25519", b"aes128-ctr", b"aes128-ctr,3des-cbc", b"hmac-sha2-256",
             b"hmac-md5", b"none", b"none", b"", b""]
    body = b"\x14" + bytes(16) + b"".join(struct.pack("!I", len(x)) + x for x in lists) + bytes(5)
    packet = struct.pack("!IB", len(body) + 9, 8) + body + bytes(8)
    return lambda s: (s.sendall(b"Notice\r\nSSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n"), s.recv(200), s.sendall(packet))


def test_ssh_algorithms_are_read_before_any_key_exchange():
    with server(ssh_server(b",diffie-hellman-group1-sha1")) as port:
        host = opened(port, "ssh")
        services.identify(loopback(), [host])
    service, = host.services
    assert (service.product, service.version) == ("OpenSSH", "9.6p1") and facts(host, "os") == ["Ubuntu 24.04"]
    assert service.details["ssh_weak"] == ["3des-cbc", "diffie-hellman-group1-sha1", "hmac-md5"]


def test_ssh_algorithms_to_remove():
    """The guidance of RFC 9142 for the key exchanges, of RFC 8758 for RC4 and of RFC 4344 for the CBC modes."""
    weak = """diffie-hellman-group1-sha1 diffie-hellman-group-exchange-sha1 rsa1024-sha1 arcfour256 aes256-cbc
        gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g== gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g== ssh-dss hmac-md5 none 3des-cbc
        gss-group14-sha1-toWM5Slw5Ew8Mqkay+al2g=="""
    kept = """curve25519-sha256 diffie-hellman-group14-sha1 diffie-hellman-group-exchange-sha256 rsa2048-sha256
        gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g== gss-curve25519-sha256-toWM5Slw5Ew8Mqkay+al2g== aes128-ctr
        mlkem768x25519-sha256 chacha20-poly1305@openssh.com hmac-sha2-256 hmac-sha1 ssh-ed25519"""
    assert [a for a in f"{weak} {kept}".split() if services.WEAK_SSH.search(a)] == weak.split()


def test_a_hostile_ssh_length_is_ignored():
    huge = b"\xff\xff\xff\xff\x00\x14"
    with server(lambda s: (s.sendall(b"SSH-2.0-x\r\n"), s.recv(99), s.sendall(huge))) as port:
        host = opened(port, "ssh")
        services.identify(loopback(), [host])
    assert host.services[0].name == "ssh" and "ssh_algorithms" not in host.services[0].details


def test_unknown_banners_give_no_product():
    assert services.recognise("Welcome to nothing 1.0") == ("", "", ())
    assert services.recognise("SSH-2.0-dropbear_2022.83") == (
        "Dropbear sshd", "2022.83", ("cpe:/a:matt_johnston:dropbear_ssh_server:2022.83",))


@pytest.mark.skipif(which("openssl") is None, reason="needs openssl to create a key")
def test_tls_reading_accepts_any_certificate_and_lists_versions(tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k", "-out", "c",
                    "-days", "1", "-subj", "/CN=box.lab.test"], cwd=tmp_path, check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(tmp_path / "c", tmp_path / "k")
    tls.minimum_version = ssl.TLSVersion.TLSv1_2

    def talk(raw):
        with tls.wrap_socket(raw, server_side=True) as sock:
            sock.recv(100)
    with server(talk) as port:
        found = services.tls_facts(loopback(), IP("127.0.0.1"), port)
    assert found["certificate"]["common_name"] == "box.lab.test" and found["versions"] == ["TLSv1.2", "TLSv1.3"]
    assert found["trust"] == "self-signed certificate"


def test_upnp_description_is_bounded_and_refuses_entities():
    page = (b"<root xmlns='urn:x'><device><manufacturer>Synology</manufacturer><modelName>DS920+</modelName>"
            b"<modelNumber>DS920+</modelNumber><serialNumber>0000</serialNumber></device></root>")
    head = b"HTTP/1.1 200 OK\r\n\r\n"
    host = HostRecord(IP("127.0.0.1"))
    with server(lambda s: (s.recv(2000), s.sendall(head + page))) as port:
        services.upnp_description(loopback(), host, port, "/d.xml")
    assert facts(host, "model") == ["DS920+"] and facts(host, "serial") == []
    bomb = b"<!DOCTYPE r [<!ENTITY a 'b'>]><r>&a;</r>"
    with server(lambda s: (s.recv(2000), s.sendall(head + bomb))) as port, pytest.raises(ValueError):
        services.upnp_description(loopback(), host, port, "/d.xml")
