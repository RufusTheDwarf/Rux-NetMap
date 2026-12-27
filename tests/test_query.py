"""The search language: what it finds, and what it refuses."""
from __future__ import annotations

import pytest

from ruxnetmap.core.inventory import Address, Device, Presence, Service, Value
from ruxnetmap.core.model import Level, PortState
from ruxnetmap.core.query import FIELDS, QueryError, complete, parse, wildcard
from ruxnetmap.core.text import utc_now


def device(ip="192.168.50.10", mac="00:1B:21:00:00:10", services=(), presence=Presence.OBSERVED, tags=(),
           findings=None, marks=(), **values):
    now = utc_now()
    found = Device("d", "2020-01-01T00:00:00.000Z", now, presence, latency_ms=4.2, tags=tags,
                   findings=findings or {}, marks=set(marks))
    found.addresses.append(Address(ip, mac, now, now))
    for key, value in values.items():
        found.values[key] = Value(value, Level.HIGH, 90, "test", "given", now)
    for port, name, product, version in services:
        found.services.append(Service("tcp", port, PortState.OPEN, name, product, version, first_seen=now))
    return found


SERVER = device(vendor="Intel Corporate", type="server", hostname="web-01.corp.example", os="Debian 12",
                services=[(22, "ssh", "OpenSSH", "9.2p1"), (443, "https", "nginx", "")], tags=("prod", "dmz"),
                findings={"high": 1}, marks=("rule:tls-old-version", "CVE-2024-6387"))


@pytest.mark.parametrize("text", [
    "vendor:Intel type:server port:443 service:ssh status:online risk:high network:192.168.50.0/24",
    "", "web-01", "WEB corp", "192.168.50.10", "ip:192.168.50.*", "ip:192.168.5", "001b21", "mac:00-1B-21",
    "00:1B:21:00:00:10", "port:>1000,22", "port:400-500", "-port:80", "software:openssh version:9.2",
    "version:unknown", "service:http", "service:tls", "tag:prod", "-tag:test", "os:debian", 'os:"debian 12"',
    "vendor:=\"intel corporate\"", "vendor:int*rate", "cve:2024", "cve:CVE-2024-6387", "cve:any", "finding:tls",
    "risk:>=medium", "first:>30d", "seen:<1h", "latency:<10", "approved:no", "criticality:normal", "location:none",
    "HOST:web*", "net:192.168.0.0/16", "seen:2020-01-31",
    "opened:2020-01-31T08:30", "-seen:2999-01-01",
])
def test_matches(text):
    assert parse(text).device(SERVER)


@pytest.mark.parametrize("text", [
    "type:printer", "port:80", "-port:443", "service:rdp", "status:offline", "risk:critical", "risk:none",
    "network:10.0.0.0/8", "tag:none", "web-02", "vendor:=intel", "cve:2023", "cve:none", "finding:smb",
    "port:443 -service:https", "seen:>1h", "approved:yes", "proto:udp",
])
def test_does_not_match(text):
    assert not parse(text).device(SERVER)


@pytest.mark.parametrize("text", [
    "colour:red", "port:abc", "port:99999", "type:toaster", "risk:awful", "network:192.168.1.1", "ip:zz",
    "status:maybe", "seen:yesterday", "seen:2026-13-45", "first:<2026-01-31", 'name:"open', "port:", "mac:zz",
    "cert:blue", "approved:perhaps", "x" * 1001,
])
def test_refuses_what_it_does_not_understand(text):
    with pytest.raises(QueryError):
        parse(text)


def test_an_unknown_field_suggests_the_nearest_one():
    with pytest.raises(QueryError) as error:
        parse("vendr:intel")
    assert "vendor" in str(error.value)


def test_service_conditions_apply_to_one_service():
    query = parse("type:server port:443")
    assert [s.port for s in SERVER.open_services if query.service(SERVER, s)] == [443]
    # On a device, two conditions can be met by two different services.
    assert parse("port:443 software:openssh").device(SERVER)
    assert not any(parse("port:443 software:openssh").service(SERVER, s) for s in SERVER.open_services)


def test_wildcards_stay_linear():
    assert wildcard("*a*b*", "xxaxxbxx") and not wildcard("a?c", "ac")
    assert not wildcard("*a" * 40 + "b", "a" * 5000)


def test_completion_offers_fields_then_values():
    assert "vendor:" in complete("type:server ven")
    assert complete("type:ser") == ["server"]
    assert complete("tag:", [SERVER]) == ["dmz", "prod"]
    assert complete("vendor:in", [SERVER]) == ['"Intel Corporate"']
    assert all(f.help for f in FIELDS.values())


def test_nothing_is_evaluated():
    for text in ("__import__('os')", "name:{0.__class__}", "name:%(x)s", "name:(a+)+$"):
        assert not parse(text).device(SERVER)
