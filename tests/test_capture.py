"""Captures: the reader, the dissectors, the analysis, what the inventory learns, and the live capture.

Every frame is synthetic (tests/packets.py). The numbers are compared with tshark when it is installed.
"""
from __future__ import annotations

import base64
import errno
import gzip
import json
import os
import random
import re
import shutil
import stat
import struct
import subprocess
import sys
import threading
import time
from dataclasses import replace
from datetime import timedelta
from io import BytesIO
from ipaddress import ip_interface
from pathlib import Path

import pytest

import packets as P
from fakes import IP
from packets import PC, REMOTE, ROUTER, SERVER, Session, Tape
from ruxnetmap import config, interop
from ruxnetmap.capture import analysis, files, live, observe
from ruxnetmap.capture.analysis import Analyser, analyse
from ruxnetmap.capture.files import SECOND, Capture
from ruxnetmap.capture.live import CapturePlan, CaptureTool, captures, listen_neighbours, record
from ruxnetmap.capture.model import Analysis, Neighbour, Weight, by_device
from ruxnetmap.capture.naming import pointed
from ruxnetmap.capture.observe import Known, analyses, import_capture, keep_neighbours, stored_analysis
from ruxnetmap.core import privileges
from ruxnetmap.core.errors import ImportRejected, RuxError, StopScan, ToolError
from ruxnetmap.core.model import HostRecord, PortState, ServiceFact
from ruxnetmap.core.process import ToolResult
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import parse_iso, utc_now
from ruxnetmap.engine.digest import digest
from ruxnetmap.net import dnswire
from ruxnetmap.net.base import Interface
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.storage.workspace import Workspaces

PC_CARD, SERVER_CARD, ROUTER_CARD = (P.card(ip).upper() for ip in (PC, SERVER, ROUTER))
FRAME = P.datagram(PC, 5000, SERVER, 6000, b"synthetic")


def read(tape):
    work = Analyser()
    work.read(tape.capture())
    return work.result()


def note(found, name):
    return next((o for o in found.observations if o.id == name), None)


def texts(found):
    """Everything an operator can read in an analysis."""
    return json.dumps(found.dump(), ensure_ascii=False)


# Files

def tape_of_three():
    return Tape().add(FRAME, P.arp(1, PC_CARD, PC, SERVER), P.datagram(SERVER, 6000, PC, 5000, b"answer"))


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("nanoseconds", [True, False])
def test_pcap_in_both_byte_orders_and_both_resolutions(order, nanoseconds):
    tape = tape_of_three()
    capture = Capture(BytesIO(P.pcap(tape.packets, order=order, nanoseconds=nanoseconds)))
    assert list(capture) == tape.packets
    assert (capture.format, capture.count, capture.notices) == ("pcap", 3, [])


@pytest.mark.parametrize("order", ["<", ">"])
def test_pcapng_blocks_interfaces_and_resolutions(order):
    """Each interface has its own link type and its own clock. A second section starts its numbering again."""
    raw = P.ipv4(P.udp(1, 2, b"x"), PC, SERVER, 17)
    second = 1_790_000_000
    data = b"".join((
        P.section(order, P.option(3, b"Test system", order), P.option(4, b"Test program 1.2", order)),
        P.interface(1, order, P.option(2, b"eth0", order), P.option(11, b"\0tcp port 80", order)),
        P.interface(101, order, P.option(9, b"\x83", order), P.option(14, struct.pack(order + "q", 100), order)),
        P.enhanced(second * 1_000_000 + 5, FRAME, order, length=500),
        P.enhanced(second * 8 + 4, raw, order, number=1),
        P.block(0x0BAD, b"block of another program", order),
        P.obsolete(second * 1_000_000, FRAME, order),
        P.simple(FRAME, order),
        P.statistics(7, order),
        P.section("<" if order == ">" else ">"), P.interface(1, "<" if order == ">" else ">"),
        P.enhanced(second * 1_000_000, FRAME, "<" if order == ">" else ">")))
    capture = Capture(BytesIO(data))
    assert list(capture) == [
        (second * SECOND + 5_000, 0, 500, FRAME), ((second + 100) * SECOND + SECOND // 2, 1, len(raw), raw),
        (second * SECOND, 0, len(FRAME), FRAME), (0, 0, len(FRAME), FRAME), (second * SECOND, 2, len(FRAME), FRAME)]
    assert (capture.system, capture.program) == ("Test system", "Test program 1.2")
    assert [(t.link, t.name, t.filter, t.lost) for t in capture.taps] == [
        (1, "eth0", "tcp port 80", 7), (101, "", "", 0), (1, "", "", 0)]


def test_a_section_of_an_unknown_version_is_skipped_and_announced(tmp_path):
    """Its blocks can have another layout. The specification asks to go to the next section."""
    second = 1_790_000_000_000_000
    known, strange = P.interface() + P.enhanced(second, FRAME), P.interface(101, ">") + P.block(6, bytes(8), ">")
    capture = Capture(BytesIO(P.section(version=(1, 2)) + known + P.section(">", version=(2, 0)) + strange * 3
                              + P.section(version=(1, 7)) + known + P.section() + known))
    assert [(n, d) for _, n, _, d in capture] == [(0, FRAME), (1, FRAME)]
    assert [str(n) for n in capture.notices] == [
        "A part of this file uses the version 2.0 of its format, which is unknown. Its packets were not read."]
    path = tmp_path / "later.pcapng"
    path.write_bytes(P.section(version=(2, 0)) + known)
    with pytest.raises(ImportRejected, match="its version is unknown"):
        analyse(path)


@pytest.mark.parametrize("build", [P.pcap, P.pcapng])
def test_a_file_cut_anywhere_keeps_the_packets_that_precede(build):
    tape = tape_of_three().packets
    data, borders = build(tape), [len(build(tape[:n])) for n in range(4)]
    for end in range(borders[0], len(data)):
        capture = Capture(BytesIO(data[:end]))
        found = [d for *_, d in capture]
        assert found == [d for *_, d in tape][:len(found)]
        assert capture.count == len(found) == sum(end >= b for b in borders[1:])
        assert len(capture.notices) == (end not in borders)      # Between two packets, nothing shows the cut.


@pytest.mark.parametrize("build", [P.pcap, P.pcapng])
def test_the_empty_end_left_by_a_stopped_computer_is_reported(build):
    capture = Capture(BytesIO(build(tape_of_three().packets) + bytes(4096)))
    assert len(list(capture)) == 3
    assert [str(n) for n in capture.notices] == [
        "The end of the file was never written. Packets read before this point: 3."]


def _swapped(offset, value):
    data = bytearray(P.pcapng(tape_of_three().packets))
    data[offset:offset + len(value)] = value
    return bytes(data)


FIRST = len(P.pcapng([]))         # offset of the first packet of a pcapng file


@pytest.mark.parametrize(("data", "problem"), [
    (P.pcap(tape_of_three().packets)[:24] + struct.pack("<IIII", 1, 1, 1 << 30, 1 << 30) + bytes(99),
     "a packet has an impossible size"),
    (_swapped(FIRST + 4, b"\xff\xff\xff\x7f"), "a block has an impossible size"),
    (_swapped(FIRST + 4, b"\x03\0\0\0"), "a block has an impossible size"),
    (_swapped(FIRST + 20, b"\xff\xff\0\0"), "a packet has an impossible size"),
    (_swapped(FIRST + 8, b"\x09\0\0\0"), "a packet belongs to no interface"),
    (_swapped(FIRST - 4, b"\x44\0\0\0"), "the two sizes of a block are different"),
    (P.section() + P.interface() + P.block(6, bytes(8)), "a packet has an impossible size"),
    (b"\x0a\x0d\x0d\x0a\x1c\0\0\0ABCD" + bytes(16), "the byte order of a section is unknown"),
    (P.section() + P.interface() * 1025, "it describes too many interfaces"),
    (b"\xd4\xc3\xb2\xa1\x02\0\x04\0", "its header is incomplete"),
    (struct.pack("<IHHiIII", 0xA1B2C3D4, 9, 4, 0, 0, 65535, 1), "its version is unknown"),
])
def test_a_file_that_contradicts_itself_is_refused_with_the_reason(tmp_path, data, problem):
    path = tmp_path / "damaged.pcapng"
    path.write_bytes(data)
    with pytest.raises(ImportRejected, match=r'^"damaged\.pcapng" is damaged after packet \d+: ' + problem):
        analyse(path)


@pytest.mark.parametrize("build", [P.pcap, P.pcapng])
def test_a_compressed_capture_is_read_like_the_others(ws, tmp_path, build):
    tape, path, steps = everything(), tmp_path / "office.pcap.gz", []
    path.write_bytes(gzip.compress(build(tape.packets)))
    assert interop.recognise(path) == "capture"
    found = interop.load(ws, path, progress=lambda text, part: steps.append(part))
    kept = stored_analysis(ws, found.run_id)
    assert (kept.packets, kept.size, kept.notices) == (len(tape.packets), path.stat().st_size, [])
    assert found.devices == 4 and min(steps) >= 0 and max(steps) == 1


def test_a_compressed_capture_without_its_end_keeps_what_precedes(tmp_path):
    path, tape = tmp_path / "cut.pcap.gz", everything()
    whole = gzip.compress(P.pcap(tape.packets))
    path.write_bytes(whole[:len(whole) // 2])
    found = analyse(path)
    assert 0 < found.packets < len(tape.packets)
    assert [str(n)[:43] for n in found.notices] == ["The end of this compressed file is missing.",
                                                    "The file ends in the middle of a packet. Pa"]
    path.write_bytes(whole[:-8])                          # The packets are complete, their verification is not.
    found = analyse(path)
    assert found.packets == len(tape.packets)
    assert [str(n) for n in found.notices] == ["The end of this compressed file is missing."]


def test_a_damaged_or_enormous_compressed_capture_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "x.pcap.gz"
    data = bytearray(gzip.compress(P.pcap(everything().packets)))
    for place in (len(data) // 2, len(data) - 6):         # inside the packets, then in their verification
        path.write_bytes(data[:place] + bytes([data[place] ^ 0xFF]) + data[place + 1:])
        with pytest.raises(ImportRejected, match=r'"x\.pcap\.gz" is damaged'):
            analyse(path)
    large = P.datagram(PC, 1, SERVER, 2, bytes(60_000), total=0)
    path.write_bytes(gzip.compress(P.pcap([(P.START, 0, len(large), large)] * 200)))
    monkeypatch.setattr(config, "MAX_CAPTURE_BYTES", 5_000_000)
    assert path.stat().st_size < 100_000
    with pytest.raises(ImportRejected, match="larger than the accepted limit"):
        analyse(path)


@pytest.mark.parametrize("data", [b"only a text\n" * 50, gzip.compress(P.pcap([]), mtime=0)])
def test_a_compressed_file_that_is_not_a_capture_is_not_taken_for_one(tmp_path, data):
    path = tmp_path / "notes.gz"
    path.write_bytes(gzip.compress(data))
    with pytest.raises(ImportRejected, match=r"is compressed\. Extract it first"):
        interop.recognise(path)
    with pytest.raises(ImportRejected, match=r"is not a packet capture|is compressed"):
        analyse(path)


@pytest.mark.parametrize(("data", "expected"), [
    (b"", "is empty"), (b"\x28\xb5\x2f\xfdrest", "is compressed. Extract it first"),
    (b"\x1f\x8b\x08" + bytes(6) + b"\3not compressed", "is damaged: its compressed content is not valid"),
    (b"<?xml version='1.0'?>", "is not a packet capture. Accepted: pcap and pcapng"), (b"GMBU", "pktmon etl2pcap")])
def test_other_files_are_refused_with_what_to_do(tmp_path, data, expected):
    path = tmp_path / "other.cap"
    path.write_bytes(data)
    with pytest.raises(ImportRejected, match=expected.replace(".", r"\.")):
        analyse(path)


def test_a_file_that_cannot_be_read_or_is_too_large_is_refused(tmp_path, monkeypatch):
    with pytest.raises(ImportRejected, match="cannot be read"):
        analyse(tmp_path / "absent.pcap")
    with pytest.raises(ImportRejected, match="is not a file"):
        analyse(tmp_path)
    path = tape_of_three().save(tmp_path / "large.pcap")
    monkeypatch.setattr(config, "MAX_CAPTURE_BYTES", 100)
    with pytest.raises(ImportRejected, match="larger than the accepted limit"):
        analyse(path)


def test_the_secrets_of_encrypted_sessions_are_never_read(tmp_path):
    secret = b"CLIENT_RANDOM 5ec2e7 0ddba11"
    path = tmp_path / "keys.pcapng"
    path.write_bytes(P.section() + P.block(10, struct.pack("<II", 0x544C534B, len(secret)) + secret) + P.interface()
                     + P.enhanced(1, FRAME))
    found = analyse(path)
    assert "contains the secrets of encrypted sessions" in str(found.notices[0])
    assert "0ddba11" not in texts(found)


def test_the_writer_gives_a_file_that_the_reader_accepts():
    tape = tape_of_three().cut(40)
    out = BytesIO()
    assert files.save(out, tape.packets) == 3
    assert list(Capture(BytesIO(out.getvalue()))) == tape.packets


def test_a_link_type_that_is_not_read_is_counted_and_announced(tmp_path):
    path = tmp_path / "radio.pcap"
    path.write_bytes(P.pcap(tape_of_three().packets, link=127))
    found = analyse(path)
    assert (found.packets, found.unread, found.endpoints) == (3, {"802.11 radiotap": 3}, [])
    assert str(found.notices[0]) == "3 packets were not read: their link type, 802.11 radiotap, is not supported."


# Headers

IPV4 = P.ipv4(P.tcp(50000, 443, "S"), PC, SERVER, 6)
IPV6 = P.ipv6(P.tcp(50000, 443, "S"), "2001:db8::20", "2001:db8::10", 6)
COOKED = struct.pack("!HHH", 0, 1, 6) + P.raw_mac(PC_CARD) + bytes(2)


@pytest.mark.parametrize(("link", "frame"), [
    (files.ETHERNET, P.ethernet(0x0800, IPV4, PC_CARD, SERVER_CARD)),
    (files.ETHERNET, P.ethernet(0x0800, IPV4, PC_CARD, SERVER_CARD, (20,))),
    (files.ETHERNET, P.ethernet(0x0800, IPV4, PC_CARD, SERVER_CARD, (100, 20))),
    (files.RAW, IPV4), (228, IPV4), (files.COOKED, COOKED + b"\x08\0" + IPV4),
    (files.COOKED2, b"\x08\0\0\0\0\0\0\1\0\1\0\6" + P.raw_mac(PC_CARD) + bytes(2) + IPV4),
    (files.NULL, b"\2\0\0\0" + IPV4), (files.LOOP, b"\0\0\0\2" + IPV4),
    (files.ETHERNET, P.ethernet(0x86DD, IPV6, PC_CARD, SERVER_CARD)), (files.RAW, IPV6),
    (files.NULL, b"\x1e\0\0\0" + IPV6), (files.LOOP, b"\0\0\0\x18" + IPV6),
], ids=lambda v: str(v) if isinstance(v, int) else "")
def test_every_supported_link_type_leads_to_the_same_conversation(link, frame):
    work = Analyser()
    work.read(Capture(BytesIO(P.pcap([(P.START, 0, len(frame), frame)], link=link))))
    found = work.result()
    conversation, = found.conversations
    assert (conversation.proto, conversation.a_port, conversation.b_port) == ("tcp", 50000, 443)
    assert (conversation.a, conversation.b) in ((PC, SERVER), ("2001:db8::20", "2001:db8::10"))
    assert not found.malformed and not found.unread


def test_vlan_tags_are_counted_and_a_priority_tag_is_not_a_vlan():
    tags = ((20,), (20,), (100, 20), (0,))
    found = read(Tape().add(*(P.datagram(PC, 1, SERVER, 2, b"x", vlans=v) for v in tags)))
    assert [(v.id, v.packets) for v in found.vlans] == [("20", 2), ("100.20", 1)]
    assert found.conversations[0].packets == 4


def test_ipv4_options_padding_and_the_missing_length_of_a_large_segment():
    data = b"GET / HTTP/1.1\r\nHost: web-01.lab.test\r\n\r\n"
    with_options = P.packet(P.tcp(50000, 80, "PA", 1, 1, data), PC, SERVER, 6, options=b"\x94\4\0\0")
    # A card that cuts the segments itself receives a packet without length.
    without_length = P.packet(P.tcp(50001, 80, "PA", 1, 1, data), PC, SERVER, 6, total=0)
    padded = P.packet(P.tcp(50002, 80, "A", 1, 1), PC, SERVER, 6) + bytes(6)
    found = read(Tape().add(with_options, without_length, padded))
    assert found.http_methods == {"GET": 2} and found.tcp.segments == 2
    assert {c.name for c in found.conversations} == {"web-01.lab.test", ""}


def test_fragments_are_counted_and_their_content_is_never_read_as_a_header():
    whole = P.udp(5000, 53, dnswire.query("web-01.lab.test", 1, 7) + bytes(1000))
    first = P.packet(whole[:800], PC, SERVER, 17, ident=9, piece=0x2000)
    second = P.packet(whole[800:], PC, SERVER, 17, ident=9, piece=100)
    found = read(Tape().add(first, second))
    assert (found.fragments, found.malformed) == (2, {})
    assert {(c.b_port, c.service) for c in found.conversations} == {(53, "DNS"), (0, "IP fragments")}


def test_the_extension_headers_of_ipv6_are_crossed():
    content = P.tcp(50000, 443, "S")
    hop_by_hop, routing = b"\x2b\0" + bytes(6), b"\x06\x02" + bytes(22)
    found = read(Tape().add(P.packet(hop_by_hop + routing + content, "2001:db8::20", "2001:db8::10", 0)))
    assert [(c.proto, c.b_port) for c in found.conversations] == [("tcp", 443)]
    fragment = b"\x06\0" + struct.pack("!HI", 8 | 1, 77) + content
    found = read(Tape().add(P.packet(fragment, "2001:db8::20", "2001:db8::10", 44)))
    assert found.fragments == 1 and found.conversations[0].b_port == 0


NEAR, FAR = "fe80::250:56ff:fea8:2a14", "fe80::250:56ff:fea8:2a01"      # this computer and the router


def everything():
    """One exchange of each protocol that the dissectors know."""
    tape = Tape()
    tape.add(P.arp(1, PC_CARD, PC, SERVER), P.arp(2, SERVER_CARD, SERVER, PC, PC_CARD))
    tape.add(P.datagram(PC, 5000, ROUTER, 53, dnswire.query("web-01.lab.test", 1, 7, recursive=True)),
             P.datagram(ROUTER, 53, PC, 5000, P.dns_answer("web-01.lab.test", 1, 7, (
                 P.record("web-01.lab.test", 1, P.raw_ip(SERVER)),))))
    session = Session(tape).open()
    session.send("client", P.client_hello("web-01.lab.test", protocols=("h2",), filler=1500))
    session.send("server", P.server_hello(0x0303, "h2") + P.certificate()).close()
    web = Session(tape, port=80, client_port=50001).open()
    web.send("client", b"GET / HTTP/1.1\r\nHost: web-01.lab.test\r\n\r\n")
    web.send("server", b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\nhello").close()
    tape.add(P.datagram("0.0.0.0", 68, "255.255.255.255", 67, P.dhcp(3, PC_CARD, hostname="pc-20", requested=PC),
                        source_mac=PC_CARD, target_mac=P.EVERYONE),
             P.datagram(ROUTER, 67, PC, 68, P.dhcp(5, PC_CARD, reply=True, offered=PC, server=ROUTER,
                                                   mask="255.255.255.0", gateway=ROUTER, dns=ROUTER, lease=3600)))
    tape.add(P.datagram(SERVER, 5353, "224.0.0.251", 5353, P.announcement(
        P.record("_ipp._tcp.local", 12, P.dns_name("Printer._ipp._tcp.local")),
        P.record("Printer._ipp._tcp.local", 33, struct.pack("!3H", 0, 0, 631) + P.dns_name("printer.local")),
        P.record("Printer._ipp._tcp.local", 16, P.texts(ty="LaserJet", usb_MFG="HP")),
        P.record("printer.local", 1, P.raw_ip(SERVER))), ttl=255))
    tape.add(P.datagram(PC, 137, "192.168.42.255", 137, P.netbios_registration("PC-20", PC)),
             P.datagram(SERVER, 1900, "239.255.255.250", 1900,
                        b"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\nSERVER: Linux/4.4 UPnP/1.0 NAS/7\r\n"
                        b"USN: uuid:4c414200-0000-4000-8000-000000000001::upnp:rootdevice\r\n\r\n"))
    system, address = "Cisco IOS Software, Version 15.0(2)SE11", "192.168.42.2"
    tape.add(P.lldp("00:1c:58:00:00:00", "Gi1/0/24", name="sw-core", system=system, address=address, vlan=20),
             P.cdp("sw-core(FOC1234X0AB)", "GigabitEthernet1/0/24", platform="cisco WS-C2960", address=address),
             P.stp("00:1c:58:00:00:00", "00:1c:58:00:00:00"))
    lost = P.ipv4(P.udp(6000, 7000, b"x" * 8), PC, REMOTE, 17)
    tape.add(P.packet(P.icmp(3, 4, b"\0\0" + (1400).to_bytes(2), lost), ROUTER, PC, 1))
    asked = P.raw_ip(FAR) + b"\1\1" + P.raw_mac(PC_CARD)
    answer = P.raw_ip(FAR) + b"\2\1" + P.raw_mac(ROUTER_CARD)
    prefix = b"\3\4\x40\xc0" + bytes(12) + P.raw_ip("2001:db8:42::")
    router = bytes(8) + b"\1\1" + P.raw_mac(ROUTER_CARD) + prefix
    for message, source, target, card in (
            (P.icmp(135, 0, data=asked), NEAR, "ff02::1:ffa8:2a01", PC_CARD),
            (P.icmp(136, 0, b"\x60\0\0\0", answer), FAR, NEAR, ROUTER_CARD),
            (P.icmp(134, 0, b"\x40\0\7\x08", router), FAR, "ff02::1", ROUTER_CARD)):
        tape.add(P.packet(message, source, target, 58, ttl=255, source_mac=card))
    return tape


def test_every_protocol_is_read_from_complete_packets():
    found = read(everything())
    assert found.malformed == {}
    assert {s.name for s in found.protocols if not s.guessed} >= {
        "ARP", "DNS", "TLS", "HTTP", "DHCP", "mDNS", "NetBIOS", "SSDP", "LLDP", "CDP", "STP", "ICMP", "ICMPv6"}
    names = {e.ip: e.names for e in found.endpoints}
    assert names[SERVER] == {"web-01.lab.test": "DNS", "printer.local": "mDNS"}
    assert names[PC] == {"PC-20": "NetBIOS"}
    announcer, = found.announcers
    assert announcer.services == [{"type": "_ipp._tcp", "instance": "Printer", "port": 631,
                                   "text": {"ty": "LaserJet", "usb_mfg": "HP"}}]
    assert announcer.upnp == {"types": ["upnp:rootdevice"], "server": "Linux/4.4 UPnP/1.0 NAS/7",
                              "uuid": "4c414200-0000-4000-8000-000000000001"}


def test_a_device_that_speaks_for_a_sleeping_one_does_not_take_its_services():
    """An Apple TV answers in the place of the computers that sleep (Bonjour Sleep Proxy)."""
    place = struct.pack("!3H", 0, 0, 22) + P.dns_name("laptop.local")
    told = P.announcement(P.record("_ssh._tcp.local", 12, P.dns_name("Laptop._ssh._tcp.local")),
                          P.record("Laptop._ssh._tcp.local", 33, place),
                          P.record("laptop.local", 1, P.raw_ip(PC)))
    found = read(Tape().add(P.datagram(SERVER, 5353, "224.0.0.251", 5353, told, ttl=255), FRAME))
    assert found.announcers == []
    assert {e.ip: e.names for e in found.endpoints if e.names} == {PC: {"laptop.local": "mDNS"}}


def test_a_packet_cut_at_any_length_never_raises():
    """Header captures cut every packet. The counters stay exact, whatever could be read."""
    work, total = Analyser(), 0
    for moment, _, length, frame in everything().packets:
        cuts = range(0, len(frame), 1 if len(frame) < 400 else 7)
        total += len(cuts)
        work.read(Capture(BytesIO(P.pcap([(moment, 0, length, frame[:n]) for n in cuts]))))
    found = work.result()
    assert found.packets == found.shortened == total == sum(s.packets for s in found.protocols)
    assert found.malformed == {}            # Missing from the file is not the same as wrong.


def leaves(value):
    if isinstance(value, (dict, list)):
        for item in (*value, *value.values()) if isinstance(value, dict) else value:
            yield from leaves(item)
    elif isinstance(value, str) and value:
        yield value


def words(found):
    """Every name, version and identifier that the network gave."""
    data = found.dump()
    return set(leaves([[data[k] for k in ("neighbours", "announcers", "dns_names", "leases", "dhcp", "routers")],
                       [c["name"] for c in data["conversations"]], [list(e["names"]) for e in data["endpoints"]],
                       [[s[k] for k in ("product", "names", "versions", "protocols")] for s in data["listeners"]]]))


def test_a_packet_cut_at_any_length_never_gives_a_wrong_name():
    """Our own captures keep 128 bytes. Half a name is another name, and half a version is another version."""
    complete = words(read(lease(everything())))
    assert {"web-01.lab.test", "nginx/1.24.0", "Gi1/0/24", "Linux/4.4 UPnP/1.0 NAS/7"} <= complete
    for size in range(14, 700):
        assert words(read(lease(everything()).cut(size))) <= complete, size


# Nothing confidential

def test_no_password_cookie_or_content_enters_the_analysis(tmp_path):
    """The secrets below cross the network in clear, in the protocols where they are the most frequent."""
    tape, secrets = Tape(), ["Winter2026", "s3ss10n-c00kie", "card-4929", "public-write", "tok-77", "wifi-key"]
    basic = base64.b64encode(b"admin:Winter2026").decode()
    exchanges = {
        80: (f"POST /login?password=Winter2026 HTTP/1.1\r\nHost: admin:Winter2026@web-01.lab.test\r\n"
             f"Authorization: Basic {basic}\r\nCookie: id=s3ss10n-c00kie\r\n\r\n"
             f"user=admin&password=Winter2026&card-4929",
             "HTTP/1.1 200 OK\r\nServer: nginx\r\nSet-Cookie: id=s3ss10n-c00kie\r\n"
             "X-Token: tok-77\r\n\r\ncard-4929"),
        21: ("USER admin\r\nPASS Winter2026\r\n", "230 Login successful\r\n"),
        23: ("admin\r\nWinter2026\r\n", "Password: \r\n"), 110: ("PASS Winter2026\r\n", "+OK\r\n"),
        389: ("0\x1e\x02\x01\x01`\x19\x02\x01\x03\x04\x08cn=admin\x80\x0aWinter2026", "0\x0c\x02\x01\x01")}
    for number, (port, (question, answer)) in enumerate(exchanges.items()):
        session = Session(tape, port=port, client_port=51000 + number).open()
        session.send("client", question.encode()).send("server", answer.encode()).close()
    described = P.texts(model="DS920+", password="Winter2026", token="tok-77")
    tape.add(P.datagram(PC, 5000, SERVER, 161, b"0\x29\2\1\1\4\x0cpublic-write\xa0\x16"),
             P.datagram(SERVER, 5353, "224.0.0.251", 5353, P.announcement(
                 P.record("_http._tcp.local", 12, P.dns_name("NAS._http._tcp.local")),
                 P.record("NAS._http._tcp.local", 16, described)), ttl=255),
             P.datagram(SERVER, 1900, "239.255.255.250", 1900,
                        b"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\nX-KEY: wifi-key\r\n\r\n"))
    found = read(tape)
    assert found.http_methods == {"POST": 1} and found.http_statuses == {"200": 1}
    assert next(c.name for c in found.conversations if c.b_port == 80) == "web-01.lab.test"
    text = texts(found)
    assert "DS920+" in text and "nginx" in text
    for secret in (*secrets, basic, "admin", "/login", "Login successful"):
        assert secret not in text, secret
    # The same in everything that is written on the disk.
    ws = Workspaces(tmp_path).create("Site", scope=[ScopeEntry.parse("192.168.42.0/24")])
    kept = import_capture(ws, tape.save(tmp_path / "clear.pcap"))
    stored = b"".join(ws.runs.artifact(i) for i, *_ in ws.runs.artifacts(kept.run_id))
    ws.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    stored += b"".join(p.read_bytes() for p in ws.directory.rglob("*") if p.is_file())
    assert b"DS920+" in stored
    for secret in (*secrets, basic, "/login"):
        assert secret.encode() not in stored, secret


# Totals

def test_each_packet_counts_once_in_every_total():
    found = read(everything())
    tape = everything().packets
    assert found.packets == len(tape) and found.bytes == sum(n for _, _, n, _ in tape)
    assert sum(s.packets for s in found.protocols) == sum(s.packets for s in found.sizes) == found.packets
    assert (sum(found.rate.packets), sum(found.rate.bytes)) == (found.packets, found.bytes)
    assert sum(s.bytes for s in found.protocols) == found.bytes
    talk = [c for c in found.conversations if {PC, SERVER} == {c.a, c.b}]
    pc = next(e for e in found.endpoints if e.ip == PC)
    assert pc.sent_bytes >= sum(c.a_bytes if c.a == PC else c.b_bytes for c in talk) > 0


def test_the_intervals_widen_with_the_duration_and_keep_the_totals():
    tape = Tape()
    for _ in range(500):
        tape.add(FRAME, after=3_600_000 * 7)       # one packet every seven hours, for five months
    found = read(tape)
    assert len(found.rate.packets) <= 600 and found.rate.width == 21_600
    assert sum(found.rate.packets) == 500 and found.seconds == 499 * 7 * 3600


def test_sizes_have_two_limits_even_above_the_usual_maximum():
    found = read(Tape().add(FRAME, P.datagram(PC, 1, SERVER, 2, bytes(9000))))
    assert [(s.low, s.high) for s in found.sizes][-2:] == [(1024, 1518), (1519, 9042)]
    assert [s.packets for s in found.sizes] == [1, 0, 0, 0, 0, 0, 1]


def test_an_analysis_survives_json_and_the_fields_of_another_version():
    found = read(everything())
    data = json.loads(json.dumps(found.dump()))
    assert Analysis.load(data) == found
    data["invented"], data["tcp"]["invented"] = 1, 2
    del data["neighbours"], data["conversations"][0]["resets"]
    again = Analysis.load(data)
    assert again.neighbours == [] and again.packets == found.packets


def test_the_files_of_one_rotating_capture_are_read_as_a_whole(tmp_path):
    tape = Tape()
    Session(tape, port=80).open().send("client", b"GET / HTTP/1.1\r\n\r\n" * 5).close()
    half = len(tape.packets) // 2
    parts = [tmp_path / "a_00001.pcapng", tmp_path / "a_00002.pcapng"]
    for path, some in zip(parts, (tape.packets[:half], tape.packets[half:])):
        path.write_bytes(P.pcapng(some))
    together, apart = analyse(parts), read(tape)
    assert together.conversations == apart.conversations and together.tcp == apart.tcp


def test_the_analysis_reports_its_progress_and_stops_when_asked(tmp_path):
    path = tape_of_three().save(tmp_path / "small.pcap")
    seen = []
    analyse(path, progress=lambda text, part: seen.append((str(text), part)))
    assert seen[-1] == ("Reading small.pcap", 1.0)
    cancel = Cancel()
    cancel.set()
    with pytest.raises(StopScan):
        analyse(path, cancel=cancel)
    # Between two blocks that are not packets too, which can be millions.
    path.write_bytes(P.section() + P.block(99, b"") * 50)
    with pytest.raises(StopScan):
        analyse(path, cancel=cancel)


# TCP

def tcp_of(session):
    found = read(session.tape)
    return found.tcp, found.conversations[0]


def test_the_opening_of_a_connection_gives_its_client_its_state_and_its_delay():
    tcp, talk = tcp_of(Session(Tape(), trip=4.0).open().send("server", bytes(5000)).close())
    assert (talk.a, talk.b, talk.b_port, talk.state, talk.handshake_ms) == (PC, SERVER, 443, "open", 4.05)
    assert (tcp.connections, tcp.opened, tcp.handshake.count, tcp.handshake.median) == (1, 1, 1, 4.05)
    assert (tcp.segments, tcp.resent, tcp.disordered, tcp.missing) == (4, 0, 0, 0)


def test_a_segment_sent_again_after_a_silence_is_a_loss():
    session = Session(Tape()).open()
    session.segment("client", "PA", b"question", after=250)
    session.segment("client", "PA", b"question", seq=1001)
    tcp, talk = tcp_of(session)
    assert (tcp.resent, tcp.disordered, talk.resent) == (1, 0, 1)


def test_a_segment_asked_by_repeated_acknowledgements_is_a_loss_even_when_it_comes_quickly():
    session = Session(Tape(), trip=20).open()             # It comes before the delay of the connection.
    first = session.next["server"]
    session.segment("server", "PA", bytes(1000), seq=first + 1000)
    session.segment("server", "PA", bytes(1000), seq=first + 2000)
    for _ in range(3):
        session.segment("client")
    session.segment("server", "PA", bytes(1000), seq=first)
    tcp, _ = tcp_of(session)
    assert (tcp.missing, tcp.resent, tcp.disordered) == (1, 1, 0)


def test_a_segment_already_captured_can_only_be_sent_again():
    """New data goes on during a repair, so its delay looks like the one of a late packet. From a real capture."""
    session = Session(Tape(), trip=20).open()
    first = session.next["server"]
    for _ in range(6):
        session.segment("server", "PA", bytes(1000))
    session.segment("server", "PA", bytes(1000), seq=first + 1000)
    session.segment("server", "PA", bytes(1000))
    session.segment("server", "PA", bytes(2000), seq=first + 2000)        # two of them in one segment
    session.segment("server", "PA", bytes(1000))
    tcp, _ = tcp_of(session)
    assert (tcp.segments, tcp.resent, tcp.disordered, tcp.missing) == (10, 2, 0, 0)


def test_a_late_segment_fills_its_hole_once():
    session = Session(Tape(), trip=20).open()
    first = session.next["server"]
    session.segment("server", "PA", bytes(1000), seq=first + 3000)        # three segments are missing before it
    session.next["server"] = first + 4000
    session.segment("server", "PA", bytes(1000), seq=first + 1000)
    session.segment("server", "PA", bytes(1000), seq=first)
    session.segment("server", "PA", bytes(1000), seq=first + 1000)        # The middle is known now.
    session.segment("server", "PA", bytes(3000), seq=first)               # Its last part is not.
    session.segment("server", "PA", bytes(1000), seq=first + 2000)
    session.segment("server", "PA", b"end")
    tcp, _ = tcp_of(session)
    assert (tcp.missing, tcp.disordered, tcp.resent) == (1, 3, 2)


def test_a_repeated_end_is_not_data_sent_again():
    """A computer that disappeared: the other one repeats its goodbye."""
    session = Session(Tape()).open()
    end = session.next["server"]
    for delay in (200, 400, 800, 1600, 3200, 6400):
        session.segment("server", "FA", seq=end, after=delay)
    tcp, talk = tcp_of(session)
    assert (tcp.segments, tcp.resent, tcp.disordered, talk.resent) == (0, 0, 0, 0)


def test_two_segments_exchanged_on_the_way_are_not_a_loss():
    session = Session(Tape(), trip=20).open()
    first = session.next["client"]
    session.segment("client", "PA", bytes(100), seq=first + 100)
    session.segment("client", "PA", bytes(100), seq=first)
    tcp, talk = tcp_of(session)
    assert (tcp.disordered, tcp.resent, talk.disordered) == (1, 0, 1)


def test_a_packet_captured_twice_is_not_a_loss():
    session = Session(Tape()).open()
    for _ in range(40):
        frame = session.segment("client", "PA", bytes(200), after=0.01)
        session.tape.add(frame, after=1)                  # the second copy of a mirror port
    question = P.datagram(PC, 5000, ROUTER, 53, dnswire.query("web-01.lab.test", 1, 7), ident=77)
    session.tape.add(question, question)
    found = read(session.tape)
    assert (found.copies, found.tcp.resent, found.tcp.segments) == (41, 0, 40)
    assert found.dns[0].questions == 1 and found.dns[0].repeated == 0
    assert note(found, "copies") is not None


def mirrored(tape, gap=0.01):
    """Each packet two times, as a mirror port that copies both directions of a switch."""
    tape.packets = [(moment, 0, length, data) for time, _, length, data in tape.packets
                    for moment in (time, time + int(gap * 1_000_000))]
    return tape


@pytest.mark.parametrize("ends", [{}, {"client": "2001:db8::20", "server": "2001:db8::10"}])
def test_a_copy_without_identifier_is_not_a_loss_either(ends):
    """IPv6 has no identifier, and several systems leave it empty. Without it, half of the packets seemed lost."""
    session = Session(Tape(), trip=0.4, **ends).open()
    for _ in range(20):
        session.send("client", bytes(400)).send("server", bytes(3000))
    session.close()
    questions = [P.datagram(session.ends["client"][0], 5000 + n, session.ends["server"][0], 53,
                            dnswire.query("web-01.lab.test", 1, n)) for n in range(3)]
    session.tape.add(*questions, after=5)
    if not ends:
        session.tape.packets = [(t, i, n, d[:18] + b"\0\0" + d[20:]) for t, i, n, d in session.tape.packets]
    once, twice = read(session.tape), read(mirrored(session.tape))
    assert (twice.tcp.segments, twice.tcp.resent, twice.tcp.disordered, twice.tcp.repeated) == (
        once.tcp.segments, 0, 0, 0) and once.tcp.segments == 80
    assert (twice.dns[0].questions, twice.dns[0].repeated) == (3, 0)
    assert once.copies == 0 and note(twice, "copies") and not note(twice, "tcp-resent")


def test_a_segment_sent_again_without_identifier_stays_a_loss():
    """Its header can be the same. It only comes after the time of an exchange, a copy comes before."""
    session = Session(Tape(), client="2001:db8::20", server="2001:db8::10", trip=4).open()
    for _ in range(6):
        session.segment("client", "PA", bytes(500), after=6)
        session.segment("client", "PA", bytes(500), seq=session.next["client"] - 500)
    found = read(session.tape)
    assert (found.tcp.resent, found.copies, found.tcp.segments) == (6, 0, 12)


def test_the_numbering_starts_again_after_four_gigabytes():
    session = Session(Tape())
    session.next["client"] = 0xFFFFFF00
    session.open()
    session.send("client", bytes(4000))
    session.segment("client", "PA", b"end", after=300)
    session.segment("client", "PA", b"end", seq=session.next["client"] - 3)
    tcp, _ = tcp_of(session)
    assert (tcp.segments, tcp.resent, tcp.missing, tcp.disordered) == (5, 1, 0, 0)


def test_keepalives_and_closed_windows_are_neither_losses_nor_data():
    session = Session(Tape()).open().send("client", b"data")
    session.wait = session.tape.wait(60_000)
    session.segment("client", seq=session.next["client"] - 1)
    session.segment("server")
    session.segment("server", window=0)
    session.segment("server", window=0)
    tcp, talk = tcp_of(session)
    assert (tcp.keepalives, tcp.zero_windows, tcp.resent, talk.zero_windows) == (1, 2, 0, 2)
    assert note(read(session.tape), "tcp-window").addresses == [PC, SERVER]


def opening(tape, port, *answers, attempts=1, after=1000, **options):
    session = Session(tape, port=port, client_port=52000 + port, **options)
    for _ in range(attempts):
        session.segment("client", "S", seq=1000, after=after)
    for flags in answers:
        session.segment("server", flags)
    return session


def test_silence_refusal_and_filter_are_three_different_answers():
    tape = Tape()
    opening(tape, 1, attempts=3)
    opening(tape, 2, "RA")
    opening(tape, 3)
    lost = P.ipv4(P.tcp(52003, 3, "S", 1000), PC, SERVER, 6)
    tape.add(P.packet(P.icmp(3, 13, data=lost), ROUTER, PC, 1))
    opening(tape, 4)
    lost = P.ipv4(P.tcp(52004, 4, "S", 1000), PC, SERVER, 6)
    tape.add(P.packet(P.icmp(3, 1, data=lost), ROUTER, PC, 1))
    tape.wait(5000).add(FRAME)
    opening(tape, 5, after=1)                             # The capture ends before anything can be concluded.
    found = read(tape)
    assert {c.b_port: c.state for c in found.conversations if c.proto == "tcp"} == {
        1: "silent", 2: "refused", 3: "refused", 4: "silent", 5: "undecided"}
    assert next(c.openings for c in found.conversations if c.b_port == 1) == 3
    tcp = found.tcp
    assert (tcp.connections, tcp.silent, tcp.refused, tcp.undecided, tcp.repeated) == (5, 2, 2, 1, 2)
    assert [str(e) for e in note(found, "icmp-errors").evidence] == [
        "192.168.42.1, about 192.168.42.10 tcp 3: a filter forbids it",
        "192.168.42.1, about 192.168.42.10 tcp 4: the device does not answer"]


def test_a_capture_that_sees_one_direction_says_nothing_about_the_answers():
    session = Session(Tape())
    session.segment("client", "S")
    session.next["server"] += 1
    session.segment("client")
    session.segment("client", "PA", b"GET / HTTP/1.1\r\n\r\n", after=3000)
    session.segment("client", "FA")
    tcp, talk = tcp_of(session)
    assert (tcp.one_way, tcp.silent, talk.state, talk.handshake_ms) == (1, 0, "one-way", None)


def test_a_connection_that_was_already_open_keeps_its_most_probable_server():
    session = Session(Tape(), port=22)
    session.send("server", b"SSH-2.0-OpenSSH_9.6\r\n" + bytes(100))
    session.send("client", bytes(80))
    tcp, talk = tcp_of(session)
    assert (tcp.running, tcp.connections, talk.state) == (1, 0, "running")
    assert (talk.b, talk.b_port, talk.service, talk.guessed) == (SERVER, 22, "SSH", False)


def test_a_port_used_again_starts_a_new_conversation():
    tape = Tape()
    for number in range(3):
        session = Session(tape)
        session.next["client"] += number * 5000
        session.open().send("client", b"x").close()
    found = read(tape)
    assert found.tcp.opened == len(found.conversations) == 3 and found.tcp.resent == 0


def test_the_content_names_the_protocol_and_the_port_is_only_a_guess():
    tape = Tape()
    Session(tape, port=8123, client_port=50001).open().send("client", b"GET / HTTP/1.1\r\nHost: home\r\n\r\n")
    Session(tape, port=3306, client_port=50002).open().send("server", b"J\0\0\0\x0a8.0.39\0")
    Session(tape, port=443, client_port=50003).open().send("client", b"\0binary protocol")
    services = {c.b_port: (c.service, c.guessed) for c in read(tape).conversations}
    assert services == {8123: ("HTTP", False), 3306: ("MySQL", True), 443: ("HTTPS", True)}


def test_the_answer_of_a_server_tells_what_it_is_not_what_a_client_tries():
    """An inventory tool sends the same questions to every port. This case comes from a real scan."""
    tape, hello = Tape(), P.client_hello("web-01.lab.test")
    clear = Session(tape, port=80, client_port=50001).open()
    clear.send("client", hello).send("server", b"HTTP/1.1 400 Bad Request\r\nServer: nginx\r\n\r\n").close()
    shell = Session(tape, port=2222, client_port=50002).open()
    shell.send("client", b"GET / HTTP/1.0\r\n\r\n").send("server", b"SSH-2.0-OpenSSH_9.6\r\n").close()
    mute = Session(tape, port=9100, client_port=50003).open()
    mute.send("client", hello).close()
    found = read(tape)
    assert {s.port: (s.service, s.guessed) for s in found.listeners} == {
        80: ("HTTP", False), 2222: ("SSH", False), 9100: ("JetDirect", True)}
    assert {c.b_port: c.service for c in found.conversations} == {80: "HTTP", 2222: "SSH", 9100: "TLS"}
    assert found.http_statuses == {"400": 1}


# TLS

def tls(client, *server, tape=None, cut=1448, **options):
    session = Session(tape or Tape(), **options).open().send("client", client, cut)
    for data in server:
        session.send("server", data, cut)
    return session.close()


@pytest.mark.parametrize("cut", [1448, 100, 7])
def test_tls_metadata_across_any_number_of_segments(cut):
    found = read(tls(P.client_hello("Web-01.lab.test", protocols=("h2",), filler=1700),
                     P.server_hello(0x0303, "h2") + P.certificate(), cut=cut).tape)
    server, = found.listeners
    assert (server.names, server.versions, server.protocols) == (["web-01.lab.test"], ["TLSv1.2"], ["h2"])
    assert server.certificate["common_name"] == "web-01.lab.test"
    assert server.certificate["names"][:2] == ["web-01.lab.test", "intranet.lab.test"]
    assert found.tls_versions == {"TLSv1.2": 1} and found.malformed == {}


def test_the_certificate_of_tls_13_is_encrypted_and_stays_unknown():
    server, = read(tls(P.client_hello("web-01.lab.test"), P.server_hello(0x0304)
                       + b"\x17\3\3\0\x20" + bytes(32)).tape).listeners
    assert (server.versions, server.certificate) == (["TLSv1.3"], {})


def test_an_old_version_of_tls_is_worth_a_check():
    found = read(tls(P.client_hello("old.lab.test", versions=(0x0301,)), P.server_hello(0x0301)).tape)
    item = note(found, "tls-old")
    assert item.weight is Weight.CHECK and [str(e) for e in item.evidence] == ["192.168.42.10, port 443: TLSv1"]


def test_a_missing_segment_ends_the_reading_of_a_handshake():
    session = Session(Tape()).open()
    hello = P.client_hello("web-01.lab.test", filler=3000)
    start = session.next["client"]
    session.segment("client", "PA", hello[:1000])
    session.segment("client", "PA", hello[2000:3000], seq=start + 2000)
    work = Analyser()
    work.read(session.tape.capture())
    assert work.sessions._held == 0                       # Nothing waits for what will not come.
    talk, = work.result().conversations
    assert (talk.service, talk.name) == ("TLS", "")


# DNS

def ask(tape, name, ident, answer=None, delay=1.0, server=ROUTER, **options):
    tape.add(P.datagram(PC, 40000 + ident, server, 53, dnswire.query(name, 1, ident, recursive=True)), after=delay)
    if answer is not None:
        tape.add(P.datagram(server, 53, PC, 40000 + ident, P.dns_answer(name, 1, ident, answer, **options)))


def test_dns_delays_errors_silence_and_names():
    tape = Tape()
    ask(tape, "web-01.lab.test", 1, (P.record("web-01.lab.test", 1, P.raw_ip(SERVER)),), delay=5)
    ask(tape, "absent.lab.test", 2, (), code=3)
    ask(tape, "broken.lab.test", 3, (), code=2)
    ask(tape, "silent.lab.test", 4, delay=1500)
    ask(tape, "silent.lab.test", 4, delay=5000)           # The program repeats the same question.
    ask(tape, "late.lab.test", 5)                          # The capture ends before a possible answer.
    found = read(tape)
    server, = found.dns
    assert (server.questions, server.answers, server.silent, server.repeated) == (6, 3, 1, 1)
    assert server.errors == {"NXDOMAIN": 1, "SERVFAIL": 1} and server.delay.high == 5.0
    assert {n.name: (n.questions, n.errors) for n in found.dns_names}["absent.lab.test"] == (1, {"NXDOMAIN": 1})
    assert str(note(found, "dns-silent").evidence[0]) == "192.168.42.1: 1 of 6 questions"
    assert "SERVFAIL" in str(note(found, "dns-errors").evidence[0])
    assert note(found, "dns-absent").weight is Weight.INFO


def test_a_reverse_answer_names_the_address_that_was_asked():
    tape = Tape()
    name = IP(SERVER).reverse_pointer
    tape.add(P.datagram(PC, 4000, ROUTER, 53, dnswire.query(name, dnswire.PTR, 1)),
             P.datagram(ROUTER, 53, PC, 4000, P.dns_answer(name, dnswire.PTR, 1, (
                 P.record(name, dnswire.PTR, P.dns_name("web-01.lab.test")),))),
             P.datagram(SERVER, 1, PC, 2, b"x"))
    assert next(e.names for e in read(tape).endpoints if e.ip == SERVER) == {"web-01.lab.test": "reverse DNS"}


@pytest.mark.parametrize("name", ["1.2.3.in-addr.arpa", "999.2.3.4.in-addr.arpa", "x.2.3.4.in-addr.arpa",
                                  "\u0661.2.3.4.in-addr.arpa", "1.ip6.arpa", ".".join("z" * 32) + ".ip6.arpa", ""])
def test_a_reverse_name_that_is_not_an_address_gives_nothing(name):
    assert pointed(name) is None


@pytest.mark.parametrize("ip", [SERVER, "2001:db8:42::1f"])
def test_a_reverse_name_gives_back_its_address(ip):
    assert pointed(IP(ip).reverse_pointer) == pointed(IP(ip).reverse_pointer.upper()) == IP(ip).packed


# DHCP and ARP

def lease(tape, server=ROUTER, *, dns=ROUTER, client=PC, name="pc-20"):
    card, everyone = P.card(client), {"target_mac": P.EVERYONE}
    settings = {"server": server, "mask": "255.255.255.0", "gateway": ROUTER, "dns": dns, "lease": 86400}
    asked = {"source_mac": card, **everyone}
    tape.add(P.datagram("0.0.0.0", 68, "255.255.255.255", 67, P.dhcp(1, card, hostname=name, vendor="MSFT 5.0"),
                        **asked),
             P.datagram(server, 67, "255.255.255.255", 68, P.dhcp(2, card, reply=True, offered=client, **settings),
                        **everyone),
             P.datagram("0.0.0.0", 68, "255.255.255.255", 67, P.dhcp(3, card, hostname=name, requested=client),
                        **asked),
             P.datagram(server, 67, "255.255.255.255", 68, P.dhcp(5, card, reply=True, offered=client, **settings),
                        **everyone))
    return tape


def test_dhcp_servers_and_the_addresses_they_gave():
    found = read(lease(Tape()))
    server, = found.dhcp
    assert (server.ip, server.mac, server.offers, server.acks, server.lease) == (ROUTER, ROUTER_CARD, 1, 1, 86400)
    given, = found.leases
    assert (given.mac, given.ip, given.prefix, given.name, given.vendor, given.requests) == (
        PC_CARD, PC, 24, "pc-20", "MSFT 5.0", 2)
    assert note(found, "dhcp-several") is None


def test_several_dhcp_servers_are_described_without_an_accusation():
    tape = lease(lease(Tape()), SERVER, dns="192.168.42.53")
    item = note(read(tape), "dhcp-several")
    assert str(item.result) == "Several DHCP servers answer: 192.168.42.1, 192.168.42.10."
    words = " ".join(map(str, (item.result, item.hypothesis, item.following, *item.evidence))).lower()
    assert not any(w in words for w in ("malicious", "rogue", "attack", "pirate"))
    same = note(read(lease(lease(Tape()), SERVER)), "dhcp-several")
    assert "Two redundant servers" in str(same.hypothesis)


def test_a_dhcp_silence_is_only_reported_where_an_answer_would_be_seen():
    def asked():
        return P.datagram("0.0.0.0", 68, "255.255.255.255", 67, P.dhcp(1, PC_CARD), source_mac=PC_CARD,
                          target_mac=P.EVERYONE)
    elsewhere = Tape().add(asked()).wait(10_000).add(FRAME)
    assert not read(elsewhere).leases[0].silent
    # Here the capture sees what is sent to this card alone.
    beside = Tape().add(asked(), P.datagram(SERVER, 1, PC, 2, b"x")).wait(10_000).add(FRAME)
    found = read(beside)
    assert found.leases[0].silent and note(found, "dhcp-silent") is not None


def test_a_client_that_refuses_its_address_reveals_a_duplicate():
    tape = lease(Tape())
    tape.add(P.datagram("0.0.0.0", 68, "255.255.255.255", 67, P.dhcp(4, PC_CARD, requested=PC), source_mac=PC_CARD,
                        target_mac=P.EVERYONE))
    found = read(tape)
    assert found.leases[0].declined == [PC]
    assert str(note(found, "dhcp-declined").evidence[0]) == f"{PC}, refused by {PC_CARD}"


ABSENT = "192.168.42.99"


def test_an_arp_silence_is_only_reported_where_an_answer_would_be_seen():
    tape = Tape()
    for _ in range(3):
        tape.add(P.arp(1, PC_CARD, PC, ABSENT), after=1000)
    far = read(tape.wait(2000).add(FRAME))
    assert (far.arp.requests, far.arp.hidden, far.arp.silent) == (3, 3, [])
    tape.add(P.arp(1, PC_CARD, PC, SERVER), P.arp(2, SERVER_CARD, SERVER, PC, PC_CARD))
    near = read(tape.wait(2000).add(FRAME))
    assert [(r.ip, r.by, r.count) for r in near.arp.silent] == [(ABSENT, PC_CARD, 3)]
    assert str(note(near, "arp-silent").evidence[0]) == f"{ABSENT}, asked by {PC_CARD}: 3"


def test_an_address_used_by_two_cards_at_the_same_time_or_one_after_the_other():
    second = "00:1B:21:00:00:0B"
    both = Tape()
    for _ in range(2):
        both.add(P.arp(2, SERVER_CARD, SERVER, PC, PC_CARD), P.arp(2, second, SERVER, PC, PC_CARD), after=200)
    claim, = read(both).arp.claims
    assert (claim.ip, set(claim.macs)) == (SERVER, {SERVER_CARD, second}) and claim.together and claim.answered
    assert note(read(both), "address-shared").weight is Weight.CHECK
    moved = Tape().add(P.arp(2, SERVER_CARD, SERVER, PC, PC_CARD)).wait(3_600_000)
    moved.add(P.arp(1, second, SERVER, SERVER), P.arp(2, second, SERVER, PC, PC_CARD))
    found = read(moved)
    assert not found.arp.claims[0].together and note(found, "address-moved").weight is Weight.INFO
    assert (found.arp.announcements, found.arp.announced[0].by) == (1, second)


def test_a_card_that_looks_for_the_whole_network_is_shown_once():
    tape = Tape().add(P.arp(2, SERVER_CARD, SERVER, PC, PC_CARD))
    for number in range(60, 120):
        tape.add(P.arp(1, PC_CARD, PC, f"192.168.42.{number}"))
    found = read(tape.wait(3000).add(FRAME))
    assert str(note(found, "arp-sweep").evidence[0]).startswith(f"{PC_CARD}: 60 addresses, such as 192.168.42.60")
    assert note(found, "arp-silent") is None


# Routers, errors, switches

def test_the_card_of_a_router_is_not_given_to_the_addresses_behind_it():
    tape = Tape()
    tape.add(P.arp(1, ROUTER_CARD, ROUTER, PC))
    for number in range(3):
        tape.add(P.datagram(f"10.0.{number}.5", 53, PC, 5000, b"x", ttl=127))
    tape.add(P.datagram(REMOTE, 443, PC, 5001, b"x", ttl=52), P.datagram(SERVER, 1, PC, 2, b"x"))
    found = read(tape)
    cards = {e.ip: e.macs for e in found.endpoints}
    assert cards[ROUTER] == [ROUTER_CARD] and cards[SERVER] == [SERVER_CARD]
    assert cards["10.0.0.5"] == cards[REMOTE] == []
    router, = found.routers
    assert (router.mac, router.ips, router.carried) == (ROUTER_CARD, [ROUTER], 4)


def test_ipv6_neighbours_and_routers():
    found = read(everything())
    router = next(r for r in found.routers if r.announces)
    assert (router.mac, router.prefixes) == (ROUTER_CARD, ["2001:db8:42::/64"])
    cards = {e.ip: e.macs for e in found.endpoints}
    assert cards[FAR] == [ROUTER_CARD] and cards[NEAR] == [PC_CARD]


def test_the_size_accepted_by_the_path_is_read_in_the_error():
    found = read(everything())
    error, = found.icmp
    assert (error.by, error.target, error.port, error.mtu) == (ROUTER, REMOTE, 7000, 1400)
    assert str(note(found, "icmp-size").evidence[0]) == f"{ROUTER}, about {REMOTE}, size accepted 1400: 1"


def test_lldp_and_cdp_identities_belong_to_one_switch():
    found = read(everything())
    lldp, cdp = found.neighbours
    assert (lldp.name, lldp.port, lldp.vlan, lldp.capabilities) == ("sw-core", "Gi1/0/24", 20, ["bridge", "router"])
    assert (cdp.name, cdp.serial, cdp.platform, cdp.capabilities) == (
        "sw-core", "FOC1234X0AB", "cisco WS-C2960", ["switch", "igmp"])
    assert by_device([lldp, cdp]) == by_device([cdp, lldp]) == [[lldp, cdp]]
    other = replace(lldp, mac="00:1C:58:00:00:99", chassis="00:1C:58:00:00:99", addresses=["192.168.42.3"])
    assert len(by_device([lldp, other])) == 2             # The same name in one protocol is not the same device.


def test_a_neighbour_without_a_readable_port_name_shows_its_description():
    card = "48:8F:5A:00:50:01"
    assert Neighbour(port=card, port_name="eth0").port_title == "eth0"
    assert Neighbour(port="Gi1/0/24", port_name="Meeting room").port_title == "Gi1/0/24"


def test_the_spanning_tree_counts_one_change_for_all_its_announcements():
    root, other, bridge = "00:1c:58:00:00:00", "00:1c:58:00:00:77", "00:1c:58:00:00:02"
    tape = Tape()
    for _ in range(10):
        tape.add(P.stp(root, bridge, change=True), after=2000)
    tape.wait(600_000).add(P.stp(root, bridge, change=True), P.stp(other, bridge))
    found = read(tape)
    tree, = found.trees
    assert (tree.version, tree.changes, tree.roots) == ("RSTP", 2, [root.upper(), other.upper()])
    assert note(found, "stp-roots").weight is Weight.CHECK


# Limits

def test_beyond_the_limits_the_totals_stay_exact_and_the_operator_is_told(monkeypatch):
    monkeypatch.setattr(analysis, "MAX_FLOWS", 50)
    monkeypatch.setattr(analysis, "LISTED", 20)
    monkeypatch.setattr(analysis, "TROUBLED", 5)
    work, tape = Analyser(), Tape()
    work.hosts.limit = 30
    for number in range(400):
        tape.add(P.packet(P.tcp(1024 + number, 80, "S"), PC, f"192.168.42.{number % 200 + 30}", 6))
    work.read(tape.capture())
    assert len(work.flows) <= 100
    found = work.result()
    assert found.packets == sum(s.packets for s in found.protocols) == 400
    assert found.conversation_count == {"TCP": 400} == {"TCP": found.tcp.connections}
    assert len(found.conversations) == 20 and len(found.endpoints) == 30
    assert [str(n) for n in found.notices] == [
        "More than 50 conversations were followed at the same time. The ones that stayed silent were closed, and "
        "appear twice if they resumed later.",
        "The limit of 30 addresses was reached. The others are only counted in the totals.",
        "The list shows the 20 largest or most troubled conversations of the 400."]


def test_every_list_that_is_cut_says_it():
    tape, answer = Tape(), P.server_hello(0x0304)
    for number in range(70):
        tls(P.client_hello(f"site-{number}.lab.test"), answer, tape=tape, client_port=50_000 + number)
    for number in range(2100):
        tape.add(P.datagram(PC, 1024 + number, ROUTER, 53, dnswire.query(f"n{number}.lab.test", 1, number)))
    found = read(tape)
    assert len(found.listeners[0].names) == 64 and len(found.dns_names) == 2000
    assert [str(n) for n in found.notices][:2] == [
        "Some lists of names, cards or services are cut after 64 entries.",
        "The list of the DNS names shows 2000 of 2100."]


def test_packets_without_date_or_out_of_order_are_reported():
    tape = Tape().add(FRAME)
    tape.packets += [(0, 0, len(FRAME), FRAME), (P.START - 60 * SECOND, 0, len(FRAME), FRAME)]
    found = read(tape)
    assert [str(n)[:22] for n in found.notices] == ["One packet has no date", "One packet is older by"]
    assert found.seconds == 60


def test_the_first_packets_without_date_join_the_first_date_of_the_capture():
    """Otherwise the throughput and the conversation would start in 1970."""
    tape = Tape()
    tape.packets = [(moment, 0, len(FRAME), FRAME) for moment in (0, 0, *(P.START + n * SECOND for n in range(3)))]
    found = read(tape)
    assert (found.started, found.seconds, found.conversations[0].seconds) == ("2026-09-21T14:13:20.000Z", 2, 2)
    assert found.rate.width == 0.1 and found.rate.packets[:11] == [3, *[0] * 9, 1] and len(found.rate.packets) == 21


@pytest.mark.parametrize("year", [1, 1969, 2263, 9999, 300_000])
def test_a_date_that_no_capture_can_have_is_a_missing_date(year):
    shift = int((year - 1970) * 365.2425 * 86_400)
    data = P.section() + P.interface(1, "<", P.option(14, struct.pack("<q", shift))) + b"".join(
        P.enhanced(n * 1_000_000, FRAME) for n in range(3))
    work = Analyser()
    work.read(Capture(BytesIO(data)))
    found = work.result()
    assert (found.started, found.finished, found.seconds, found.rate.packets) == ("", "", 0, [3])
    assert str(found.notices[0]) == (
        "3 packets have no date, or an impossible one. They take the date of the previous one.")


# Observations

def test_each_observation_separates_the_measure_from_its_meaning():
    tape = lease(lease(everything()), SERVER)
    for port in range(1, 4):
        opening(tape, port, attempts=2)
    tape.wait(5000).add(FRAME)
    found = read(tape)
    assert {o.id for o in found.observations} == {"dhcp-several", "tcp-silent", "icmp-size", "clear-text"}
    for item in found.observations:
        assert item.hypothesis is not None and str(item.result) != str(item.hypothesis)
        assert item.weight is Weight.INFO or item.following or item.id.startswith("icmp"), item.id
    weights = [o.weight for o in found.observations]
    assert weights == sorted(weights, key=lambda w: w is not Weight.CHECK)


def test_an_ordinary_capture_raises_nothing_to_check():
    tape = lease(Tape())
    for number in range(20):
        ask(tape, f"host-{number}.lab.test", number + 1, (P.record("x", 1, P.raw_ip(SERVER)),))
        tls(P.client_hello("web-01.lab.test"), P.server_hello(0x0304), tape=tape, client_port=50000 + number)
    assert [o for o in read(tape).observations if o.weight is Weight.CHECK] == []


# The same numbers as tshark

TSHARK = shutil.which("tshark")


def tshark(path, wanted, field):
    done = subprocess.run([TSHARK, "-n", "-r", str(path), "-Y", wanted, "-T", "fields", "-e", field],
                          capture_output=True, text=True, timeout=60, check=True)
    return done.stdout.split()


def busy(seed=3):
    """Transfers with losses and exchanged segments, short sessions, questions with and without answer."""
    chance, tape = random.Random(seed), Tape()
    for number in range(12):
        session = Session(tape, port=445, client_port=41000 + number, trip=chance.uniform(0.2, 30)).open()
        data = bytes(1448)
        for _ in range(150):
            first, fate = session.next["server"], chance.random()
            if fate < 0.03:
                session.next["server"] += 1448
                session.segment("server", "A", data, after=0.02)
                session.next["server"], after = first, session.next["server"]
                for _ in range(chance.choice((1, 3))):
                    session.segment("client", after=0.02)
                tape.wait(chance.choice((0.3, 210)))
                session.segment("server", "A", data, seq=first)
                session.next["server"] = after
            elif fate < 0.05:
                session.segment("server", "A", data, seq=first + 1448, after=0.01)
                session.segment("server", "A", data, seq=first)
                session.next["server"] = first + 2896
            elif fate < 0.08:                           # lost after the capture point, while new data goes on
                for _ in range(chance.choice((2, 5))):
                    session.segment("server", "A", data, after=0.02)
                session.segment("server", "A", data, seq=first, after=0.02)
                session.segment("server", "A", data)
            else:
                session.segment("server", "A", data)
            session.segment("client")
        session.close()
    for number in range(40):
        ask(tape, f"host-{number}.lab.test", number + 1, () if number % 5 else None,
            code=3 if number % 7 == 0 else 0)
        opening(tape, 1000 + number, *(["RA"] if number % 2 else []), attempts=1 + number % 3)
    return lease(tape).wait(3000).add(FRAME)


@pytest.mark.skipif(TSHARK is None, reason="needs tshark")
@pytest.mark.parametrize("build", [everything, busy])
def test_the_counters_are_the_ones_of_tshark(tmp_path, build):
    tape = build()
    path = tape.save(tmp_path / "compared.pcap")
    found = analyse(path)

    def count(wanted):
        return len(tshark(path, wanted, "frame.number"))

    mine = "tcp && !icmp && !icmpv6"
    assert found.packets == count("frame")
    assert found.conversation_count["TCP"] == len(set(tshark(path, mine, "tcp.stream")))
    assert found.conversation_count["UDP"] == len(set(tshark(path, "udp && !icmp && !icmpv6", "udp.stream")))
    tcp = found.tcp
    assert tcp.segments == count("tcp.len > 0 && !icmp")
    assert tcp.resent == count("tcp.analysis.retransmission && tcp.len > 0")
    assert tcp.repeated == count("tcp.analysis.retransmission && tcp.flags.syn == 1")
    assert tcp.disordered == count("tcp.analysis.out_of_order")
    assert tcp.missing == count("tcp.analysis.lost_segment")
    assert tcp.resets == count("tcp.flags.reset == 1 && !icmp")
    dns = "dns && udp.port == 53 && !icmp"
    assert sum(s.questions for s in found.dns) == count(f"{dns} && dns.flags.response == 0")
    assert sum(s.answers for s in found.dns) == count(f"{dns} && dns.flags.response == 1")
    assert sum(sum(s.errors.values()) for s in found.dns) == count(f"{dns} && dns.flags.rcode > 0")
    assert sum(s.offers + s.acks for s in found.dhcp) == count("dhcp.option.dhcp == 2 || dhcp.option.dhcp == 5")
    assert (found.arp.requests, found.arp.replies) == (count("arp.opcode == 1"), count("arp.opcode == 2"))
    names = tshark(path, "tls.handshake.extensions_server_name", "tls.handshake.extensions_server_name")
    assert {c.name for c in found.conversations if c.service == "TLS"} == set(names)


# What the inventory learns

@pytest.fixture
def ws(tmp_path):
    workspace = Workspaces(tmp_path / "data").create("Site", scope=[ScopeEntry.parse("192.168.42.0/24")])
    yield workspace
    workspace.close()


def device(ws, ip):
    return next((d for d in ws.inventory.devices() if ip in d.ips), None)


def claim(found, attribute, method=""):
    return next(c for c in found.values[attribute].evidence if c["method"].startswith(method))


def test_an_import_describes_the_devices_of_the_perimeter(ws, tmp_path):
    tape = lease(everything(), name="reception")
    tape.add(P.datagram("10.0.0.5", 53, PC, 5000, b"x", ttl=127), P.datagram(REMOTE, 443, PC, 5001, b"x", ttl=52))
    kept = import_capture(ws, tape.save(tmp_path / "office.pcap"))
    run = ws.runs.get(kept.run_id)
    assert (run.kind, run.label, run.status) == ("import", "office.pcap", "completed")
    assert run.started_at.startswith("2026-09-21T14:13:20") and len(run.options["sha256"]) == 64
    assert stored_analysis(ws, kept.run_id) == kept.analysis
    assert {ip for d in ws.inventory.devices() for ip in d.ips} == {PC, SERVER, ROUTER, "192.168.42.2"}
    assert (kept.devices, kept.skipped) == (4, 2)
    assert "2 addresses are outside the perimeter of this workspace" in " ".join(map(str, kept.notices))
    pc, server, router, switch = (device(ws, ip) for ip in (PC, SERVER, ROUTER, "192.168.42.2"))
    assert pc.macs == [PC_CARD] and pc.get("hostname") == "PC-20"
    assert claim(pc, "hostname", "DHCP host name")["value"] == "reception"
    assert claim(server, "hostname", "mDNS host record")["value"] == "printer.local"
    assert {"gateway", "dhcp-server", "dns-server"} <= set(router.get("role").split(", "))
    assert [switch.get(a) for a in ("hostname", "model", "serial")] == ["sw-core", "WS-C2960", "FOC1234X0AB"]
    assert switch.type == "switch" and switch.get("os") == "Cisco IOS 15.0(2)SE11"
    web, https = server.service("tcp/80"), server.service("tcp/443")
    assert (web.name, web.product, web.state, https.tunnel) == ("http", "nginx", PortState.OPEN, "ssl")
    assert https.details["names_asked"] == ["web-01.lab.test"]


def test_a_received_file_is_never_a_strong_source_and_says_where_it_comes_from(ws, tmp_path):
    import_capture(ws, everything().save(tmp_path / "received.pcap"))
    for found in ws.inventory.devices():
        for name, value in found.values.items():
            for told in value.evidence:
                if told.get("source") == "capture":
                    assert told["score"] <= 75 and told["method"].endswith(", imported"), name
        assert all(s.score <= 75 for s in found.services)


def test_public_addresses_are_never_devices_and_private_ones_only_on_request(ws, tmp_path):
    tape = Tape().add(P.datagram("10.0.0.5", 53, PC, 5000, b"x", ttl=127), P.datagram(REMOTE, 443, PC, 5001, b"x"),
                      P.datagram("8.8.8.8", 53, PC, 5002, b"x"))
    import_capture(ws, tape.save(tmp_path / "wide.pcap"))
    assert ws.inventory.devices() == []
    import_capture(ws, tmp_path / "wide.pcap", outside=True)
    # The block of `REMOTE` is reserved for documents, so nobody uses it on the Internet.
    assert {ip for d in ws.inventory.devices() for ip in d.ips} == {"10.0.0.5", REMOTE}


def scanned(ws, *hosts, at):
    run = ws.runs.start("scan", profile="standard", started_at=at)
    ws.runs.save(run, hosts)
    ws.runs.finish(run, "completed", finished_at=at)
    digest(ws, run)
    return run


def test_the_analyses_of_a_workspace_are_listed_without_being_read(ws, tmp_path, monkeypatch):
    here = stored(ws, "mine", "2026-09-21T14:13:00.000Z")
    later = Tape(P.START + 3600 * SECOND).add(P.datagram(SERVER, 1, PC, 2, b"x")).save(tmp_path / "later.pcap")
    mine, received = (import_capture(ws, path).run_id for path in (here, later))
    keep_neighbours(ws, live.Heard(LINK, "2026-09-21T16:00:00.000Z", 35.0, [Neighbour(chassis="a", port="1")]))
    monkeypatch.setattr(ws.runs, "artifact", lambda _id: pytest.fail("An analysis was read."))
    assert analyses(ws) == [
        Known(received, "later.pcap", "2026-09-21T15:13:20.000Z", later.stat().st_size, False),
        Known(mine, "mine", "2026-09-21T14:13:20.000Z", here.stat().st_size, True)]
    live.delete(ws, "mine")
    ws.runs.rename(mine, "Reception, before the change")
    assert [(a.name, a.exists) for a in analyses(ws)] == [
        ("later.pcap", False), ("Reception, before the change", False)]
    ws.runs.delete(mine)
    assert [a.run_id for a in analyses(ws)] == [received]


def test_a_capture_proves_a_presence_and_never_an_absence(ws, tmp_path):
    before = "2026-09-20T08:00:00.000Z"
    scanned(ws, HostRecord(IP(ABSENT), "00:1B:21:00:00:99", "up", "arp-reply", None, before),
            HostRecord(IP(SERVER), SERVER_CARD, "up", "echo-reply", 1.0, before), at=before)
    kept = import_capture(ws, Tape().add(P.datagram(SERVER, 1, PC, 2, b"x")).save(tmp_path / "later.pcap"))
    assert kept.digest.summary.missing == []
    silent, seen = device(ws, ABSENT), device(ws, SERVER)
    assert (silent.presence, silent.last_seen) == ("observed", before)
    assert seen.last_seen.startswith("2026-09-21") and len(ws.inventory.devices()) == 2      # `PC` said nothing.


def test_what_the_clients_negotiate_does_not_hide_what_a_scan_established(ws, tmp_path):
    before = "2026-09-20T08:00:00.000Z"
    host = HostRecord(IP(SERVER), SERVER_CARD, "up", "echo-reply", 1.0, before)
    host.services.append(ServiceFact(
        "tcp", 443, PortState.OPEN, "nmap", "probed", 95, before, name="https", product="nginx", version="1.24.0",
        tls={"versions": ["TLSv1", "TLSv1.2"], "certificate": {"sha256": "ab", "common_name": "default"}}))
    scanned(ws, host, at=before)
    tape = tls(P.client_hello("web-01.lab.test"), P.server_hello(0x0303) + P.certificate()).tape
    import_capture(ws, tape.save(tmp_path / "session.pcap"))
    service = device(ws, SERVER).service("tcp/443")
    assert (service.product, service.version, service.tls["versions"]) == ("nginx", "1.24.0", ["TLSv1", "TLSv1.2"])
    assert service.details["tls_negotiated"] == ["TLSv1.2"]
    assert "certificate.changed" not in {c.kind for c in ws.inventory.changes()}


def test_an_open_port_is_not_identified_by_the_mere_fact_that_it_answered(ws, tmp_path):
    tape = Tape()
    for number, port in enumerate((3306, 7777, 45_000)):       # The last one is opened for a moment by a client.
        Session(tape, port=port, client_port=50_000 + number).open()
    import_capture(ws, tape.save(tmp_path / "ports.pcap"))
    found = {s.key: (s.name, s.method, s.score) for s in device(ws, SERVER).services}
    method = "connection, imported"
    assert found == {"tcp/3306": ("mysql", method, 25), "tcp/7777": ("", method, 25)}


def test_an_old_version_of_tls_seen_in_a_capture_reaches_the_audit(ws, tmp_path):
    tape = tls(P.client_hello("old.lab.test", versions=(0x0301,)), P.server_hello(0x0301)).tape
    import_capture(ws, tape.save(tmp_path / "old.pcap"))
    assert "tls-old-version" in {f.rule for f in ws.findings.select()}


def test_two_devices_with_one_address_reach_the_audit(ws, tmp_path):
    tape = Tape()
    for _ in range(2):
        tape.add(P.arp(2, SERVER_CARD, SERVER, PC, PC_CARD), P.arp(2, "00:1b:21:00:00:0b", SERVER, PC, PC_CARD))
    import_capture(ws, tape.save(tmp_path / "twins.pcap"))
    finding = next(f for f in ws.findings.select() if f.rule == "duplicate-ip")
    assert SERVER_CARD in finding.params["macs"] and "00:1B:21:00:00:0B" in finding.params["macs"]


@pytest.mark.parametrize("start", [0, 4_000_000_000 * SECOND])
def test_a_capture_with_a_wrong_clock_takes_the_date_of_the_file(ws, tmp_path, start):
    path = Tape(start).add(P.datagram(SERVER, 1, PC, 2, b"x")).save(tmp_path / "clock.pcap")
    os.utime(path, (1_790_000_000, 1_790_000_000))
    kept = import_capture(ws, path)
    assert device(ws, SERVER).last_seen == ws.runs.get(kept.run_id).started_at == "2026-09-21T14:13:20.000Z"
    assert "The dates of this capture are missing or wrong" in " ".join(map(str, kept.notices))


def test_an_empty_capture_leaves_no_run(ws, tmp_path):
    path = tmp_path / "empty.pcap"
    path.write_bytes(P.pcap([]))
    kept = import_capture(ws, path)
    assert (kept.run_id, kept.devices, [str(n) for n in kept.notices]) == (None, 0, [
        "This capture contains no packet."])
    assert interop.load(ws, path).run_id is None and ws.runs.recent() == []


def test_a_failed_import_leaves_nothing_behind(ws, tmp_path, monkeypatch):
    def fail(*_arguments):
        raise RuxError("The disk is full.")
    monkeypatch.setattr(observe, "digest", fail)
    with pytest.raises(RuxError, match="disk"):
        import_capture(ws, everything().save(tmp_path / "office.pcap"))
    assert ws.runs.recent() == [] and ws.inventory.devices() == []
    cancel = Cancel()
    cancel.set()
    with pytest.raises(StopScan):
        import_capture(ws, tmp_path / "office.pcap", cancel=cancel)
    assert ws.runs.recent() == []


def test_a_capture_is_recognised_by_its_content(ws, tmp_path):
    from ruxnetmap.interop.intake import Intake
    from ruxnetmap.interop.source import Source
    path = everything().save(tmp_path / "renamed.txt")
    source = Source(path)
    assert observe.matches(source)
    (tmp_path / "list.csv").write_text("ip,name\n192.168.42.9,nas\n")
    assert not observe.matches(Source(tmp_path / "list.csv"))
    found = observe.load(Intake(ws, source, "capture"))
    assert (found.kind, found.devices, found.skipped) == ("capture", 4, 0) and found.digest is not None


# Live captures. A program written here plays the part of dumpcap and of tcpdump.

# Sixteen characters: no system accepts an interface with this name.
LINK = Interface(3, "synthetic-link-0", "Office network", mac=PC_CARD, addresses=(ip_interface(f"{PC}/24"),))
posix = pytest.mark.skipif(sys.platform == "win32", reason="the programs that replace dumpcap are scripts")
DUMPCAP = '''#!{python}
import os, re, signal, sys, time
sys.path[:0] = {path!r}
import packets as P
arguments = sys.argv[1:]
open({log!r}, "a").write(repr(arguments) + "\\n")
open({log!r} + ".pid", "w").write(str(os.getpid()))
def value(name, start=""):
    return next((b[len(start):] for a, b in zip(arguments, arguments[1:]) if a == name and b.startswith(start)), "")
if "porto" in " ".join(arguments):
    print("That string isn't a valid capture filter (can't parse filter expression: syntax error).",
          file=sys.stderr)
    sys.exit(0 if "-d" in arguments else 1)
if "-d" in arguments:
    sys.exit(print("(000) ret #262144"))
if value("-i") == "gone0":
    sys.exit("dumpcap: There is no device named \\"gone0\\".")
stop, code = [], 0
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
tcpdump = {tcpdump}
frames = {frames!r}
size = int(value("-a", "filesize:") or value("-b", "filesize:") or 0) * 1000
seconds = float(value("-a", "duration:") or 1e9)
target, files, written, count, number = value("-w"), int(value("-b", "files:") or 1), 0, 0, 0
def start():
    global number
    number += 1
    path = target if files == 1 else target.replace(".pcapng", "_%05d_20260921141320.pcapng" % number)
    if files > 1 and number > files:
        os.unlink(target.replace(".pcapng", "_%05d_20260921141320.pcapng" % (number - files)))
    out = sys.stdout.buffer if target == "-" else open(path, "wb")
    out.write(P.pcap([]) if tcpdump else P.pcapng([]))
    return out
out, began = start(), time.monotonic()
while not stop and time.monotonic() - began < seconds:
    frame = frames[count % len(frames)]
    if count < {limit}:
        now = time.time_ns()
        data = P.pcap([(now, 0, len(frame), frame)])[24:] if tcpdump else P.enhanced(now, frame)
        out.write(data)
        out.flush()
        count, written = count + 1, written + len(data)
        if size and written >= size:
            if files == 1:
                break
            out.close()
            out, written = start(), 0
    if count == {fails[0]}:
        print({fails[1]!r}, file=sys.stderr)
        code = {fails[2]}
        break
    time.sleep({pause})
print("%d packets captured\\n0 packets dropped by kernel" % count if tcpdump else
      "Packets captured: %d\\nPackets received/dropped on interface 'eth0': %d/2 (pcap:0)" % (count, count),
      file=sys.stderr)
sys.exit(code)
'''


@pytest.fixture(autouse=True)
def no_real_network(tmp_path, monkeypatch):
    """A real capture program is only ever started on a named pipe of the test."""
    start = live.run_tool

    def checked(argv, **options):
        link = Path(argv[argv.index("-i") + 1])
        assert Path(argv[0]).is_relative_to(tmp_path) or link.is_fifo(), "This test would capture a real network."
        return start(argv, **options)
    monkeypatch.setattr(live, "run_tool", checked)


@pytest.fixture
def program(tmp_path):
    def make(name="dumpcap", frames=(FRAME,), limit=10**9, pause=0.002, fails=(-1, "", 0)):
        path = tmp_path / name
        path.write_text(DUMPCAP.format(
            python=sys.executable, path=[str(Path(__file__).parent), str(config.PACKAGE.parent)],
                                       log=str(tmp_path / "log"),
            tcpdump=name == "tcpdump", frames=list(frames), limit=limit, pause=pause, fails=fails))
        path.chmod(0o755)
        return CaptureTool(name, path)
    return make


def asked(tmp_path):
    return [json.loads(line.replace("'", '"')) for line in (tmp_path / "log").read_text().splitlines()]


@pytest.mark.parametrize("options", [
    {"seconds": 0}, {"seconds": 90_000}, {"megabytes": 0}, {"megabytes": 2048}, {"files": 0}, {"files": 200},
    {"files": 6}, {"filter": "-z /tmp/program"}, {"filter": "host 1.2.3.4\nport 1"}, {"filter": "x" * 1001}])
def test_a_capture_without_reasonable_limits_is_refused(options):
    with pytest.raises(RuxError):
        CapturePlan(**{"interface": LINK, "seconds": 60, "megabytes": 5} | options).validated()


def test_the_arguments_state_every_limit_and_never_a_shell_text():
    plan = CapturePlan(LINK, 60, 6, "tcp port 443")
    dumpcap, tshark_, tcpdump = (CaptureTool(n, Path(f"/usr/bin/{n}")) for n in ("dumpcap", "tshark", "tcpdump"))
    target = Path("/data/x.pcapng")
    assert live.command(dumpcap, plan, target) == [
        "/usr/bin/dumpcap", "-i", LINK.name, "-s", "128", "-f", "tcp port 443", "-q", "-a", "duration:60", "-a",
        "filesize:6000", "-w", "/data/x.pcapng"]
    rotating = live.command(dumpcap, replace(plan, files=3, whole=True), target)
    assert rotating[4] == "262144" and "-b filesize:2000 -b files:3" in " ".join(rotating)
    assert "-n" in live.command(tshark_, plan, target)          # Names are never asked to a server.
    assert live.command(tcpdump, plan) == [
        "/usr/bin/tcpdump", "-i", LINK.name, "-s", "128", "-w", "-", "--", "tcp port 443"]
    assert "-p" in live.command(dumpcap, replace(plan, interface=replace(LINK, kind="wifi")), target)


def test_the_operator_reads_what_is_kept_before_the_start():
    short, whole = (CapturePlan(LINK, 60, 5, whole=w).notices for w in (False, True))
    assert "sometimes the beginning of a short message" in str(short[0]) and "128" in str(short[0])
    assert "passwords" in str(whole[0])


def test_the_names_of_the_interfaces_of_windows(monkeypatch):
    link = replace(LINK, guid="{8A2B1C5E-0000-4000-8000-000000000001}")
    monkeypatch.setattr(live.sys, "platform", "win32")
    assert live.device(link) == r"\Device\NPF_{8A2B1C5E-0000-4000-8000-000000000001}"
    assert live.device(replace(link, kind="loopback")) == r"\Device\NPF_Loopback"


@posix
def test_a_capture_is_private_described_and_stops_at_its_duration(ws, tmp_path, program):
    steps = []
    kept = record(ws, CapturePlan(LINK, 1, 5, "udp"), tool=program(), progress=lambda *step: steps.append(step))
    path, = kept.files
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert (kept.interface, kept.mac, kept.addresses, kept.filter, kept.whole) == (
        "Office network", PC_CARD, [f"{PC}/24"], "udp", False)
    assert kept.packets > 50 and kept.lost == 2 and kept.size == path.stat().st_size and 0.9 < kept.seconds < 5
    assert steps[-1][0] > 0.8 and steps[-1][1] > 0 and kept.notices == []
    assert parse_iso(kept.until) - parse_iso(kept.at) == timedelta(days=30)
    assert captures(ws) == [kept] and analyse(path).packets == kept.packets
    assert [a[a.index("-f") + 1] for a in asked(tmp_path)] == ["udp", "udp"]        # checked, then used


@posix
@pytest.mark.parametrize("name", ["dumpcap", "tcpdump"])
def test_a_capture_stops_at_its_size_or_when_the_operator_asks(ws, program, name):
    big = P.datagram(PC, 1, SERVER, 2, bytes(60_000), total=0)
    kept = record(ws, CapturePlan(LINK, 60, 1), tool=program(name, [big], pause=0.005))
    assert 900_000 < kept.size < 4_000_000 and kept.seconds < 30
    assert analyse(kept.files).packets == kept.packets
    assert [str(n).partition(", ")[2] for n in kept.notices] == ["when it reached its size limit (1 MB)."]
    cancel = Cancel()
    threading.Timer(0.5, cancel.set).start()
    stopped = record(ws, CapturePlan(LINK, 60, 5), tool=program(name), cancel=cancel)
    assert stopped.seconds < 10 and analyse(stopped.files).packets == stopped.packets > 0
    assert stopped.notices == []                                # The operator knows why.
    assert stopped.files[0].suffix == (".pcap" if name == "tcpdump" else ".pcapng")


@posix
def test_a_rotating_capture_keeps_the_last_files_as_one(ws, program):
    big = P.datagram(PC, 1, SERVER, 2, bytes(50_000), total=0)
    kept = record(ws, CapturePlan(LINK, 1, 3, files=3), tool=program(frames=[big], pause=0.001))
    assert len(kept.files) == 3 and "_00001_" not in kept.files[0].name
    assert kept.packets is None and kept.notices == []          # The program also counts the files it replaced.
    done = import_capture(ws, kept.files[1])
    assert done.analysis.packets == sum(analyse(p).packets for p in kept.files) and done.analysis.file == kept.name


DOWN = 'dumpcap: The network adapter "eth0" is no longer running; the capture has stopped.'
FULL = 'dumpcap: Not all the packets could be written to the file ("/x") because there is no space left on the ' \
       'file system\non which that file resides.'


@posix
@pytest.mark.parametrize(("name", "said", "code", "reason"), [
    ("dumpcap", DOWN, 0, "the network interface was switched off or removed"),
    ("dumpcap", FULL, 1, "the disk is full"),
    ("dumpcap", "dumpcap: Frame 41 too long (-1 bytes)", 0, "Frame 41 too long (-1 bytes)"),
    ("tcpdump", "tcpdump: pcap_loop: The interface went down", 1,
     "the network interface was switched off or removed")])
def test_what_was_captured_before_an_accident_is_kept_with_the_reason(ws, program, name, said, code, reason):
    """An interface that goes down is often what the operator is looking for. The packets before it matter most."""
    kept = record(ws, CapturePlan(LINK, 30, 5), tool=program(name, fails=(40, said, code)))
    assert analyse(kept.files).packets == 40 and kept.packets == (None if code else 40) and kept.seconds < 10
    notice, = kept.notices
    assert re.fullmatch(rf"The capture ended after \S+ m?s: {re.escape(reason)}", str(notice)), str(notice)
    assert captures(ws) == [kept]                               # The reason is stored with the capture.
    done = import_capture(ws, kept.files[0])
    assert str(notice) in map(str, done.analysis.notices)


@posix
def test_an_accident_before_the_first_packet_leaves_nothing(ws, program):
    for name, said in (("dumpcap", FULL), ("tcpdump", "tcpdump: pcap_loop: The interface went down")):
        with pytest.raises(ToolError, match="The capture stopped: the "):
            record(ws, CapturePlan(LINK, 30, 5), tool=program(name, limit=0, fails=(0, said, 1)))
    assert list((ws.directory / "captures").iterdir()) == []


@posix
def test_a_full_disk_keeps_what_was_written_before(ws, program, monkeypatch):
    """This computer writes the file itself for tcpdump."""
    room, write = [20_000], live._write

    def limited(out, data):
        written = data[:room[0]]
        write(out, written)
        room[0] -= len(written)
        if len(written) < len(data):
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
    monkeypatch.setattr(live, "_write", limited)
    kept = record(ws, CapturePlan(LINK, 30, 5), tool=program("tcpdump"))
    assert kept.size == 20_000 and str(kept.notices[0]).endswith(": the disk is full")
    assert analyse(kept.files).packets > 100 and kept.packets is None


@posix
def test_the_program_ends_before_an_error_of_the_front_end_goes_up(ws, tmp_path, program):
    def closed(seconds, _size):
        if seconds > 0.3:
            raise RuntimeError("window closed")
    with pytest.raises(RuntimeError, match="window closed"):
        record(ws, CapturePlan(LINK, 20, 5), tool=program(), progress=closed)
    with pytest.raises(ProcessLookupError):
        os.kill(int((tmp_path / "log.pid").read_text()), 0)
    assert list((ws.directory / "captures").iterdir()) == []


@posix
def test_a_wrong_filter_or_a_lost_interface_starts_nothing(ws, tmp_path, program):
    with pytest.raises(RuxError, match=r'The filter "tcp porto 1" is not valid: syntax error\. Example'):
        record(ws, CapturePlan(LINK, 5, 5, "tcp porto 1"), tool=program())
    assert all("-d" in a for a in asked(tmp_path))
    with pytest.raises(ToolError, match="The interface gone0 does not exist any more"):
        record(ws, CapturePlan(replace(LINK, name="gone0", label=""), 5, 5), tool=program())
    assert list((ws.directory / "captures").iterdir()) == []


@pytest.mark.parametrize(("said", "reason"), [
    ("syntax error", "syntax error"), ("unknown host 'nas'", "unknown host 'nas'"),
    ("illegal port number 99999 > 65535", "illegal port number 99999 > 65535")])
@pytest.mark.parametrize("name", ["dumpcap", "tcpdump"])
def test_a_wrong_filter_is_explained_with_the_words_of_the_program(monkeypatch, name, said, reason):
    words = {"tcpdump": f"tcpdump: {said}", "dumpcap": (
        f"Capturing on 'eth0'\ndumpcap: Invalid capture filter \"x\" for interface 'eth0'.\n\nThat string isn't a "
        f"valid capture filter ({said}).\nSee the User's Guide for a description of the capture filter syntax.")}
    if said == "syntax error":
        words = {k: v.replace(said, "can't parse filter expression: syntax error") for k, v in words.items()}
    monkeypatch.setattr(live, "run_tool", lambda *_a, **_o: ToolResult(1, b"", words[name], 0.1))
    with pytest.raises(RuxError) as error:
        live.check_filter(CaptureTool(name, Path("/usr/bin") / name), CapturePlan(LINK, 5, 5, "x"))
    assert str(error.value) == (
        f'The filter "x" is not valid: {reason}. Example: host 192.168.1.10 and tcp port 443')


def stored(ws, name, at, *, size=1000, about=True):
    folder = live._folder(ws)
    (folder / f"{name}.pcapng").write_bytes(P.pcapng(tape_of_three().packets).ljust(size, b"\0"))
    if about:
        (folder / f"{name}.json").write_text(live._about(live.Stored(name, at, "eth0", PC_CARD, [f"{PC}/24"])))
    return folder / f"{name}.pcapng"


def test_stored_captures_are_listed_deleted_and_expire(ws):
    stored(ws, "old", "2026-08-01T08:00:00.000Z")
    stored(ws, "recent", "2026-09-20T08:00:00.000Z")
    orphan = stored(ws, "orphan", "", about=False)
    (live._folder(ws) / "damaged.json").write_text('{"at": 5, "packets": "many"}')
    os.utime(orphan, (1_790_000_000, 1_790_000_000))
    assert [(c.name, c.at[:10]) for c in captures(ws)] == [
        ("orphan", "2026-09-21"), ("recent", "2026-09-20"), ("old", "2026-08-01")]
    assert live.prune(ws, parse_iso("2026-09-21T08:00:00.000Z")) == ["old"]
    live.delete(ws, "recent")
    assert [c.name for c in captures(ws)] == ["orphan"]
    with pytest.raises(RuxError, match="There is no capture called recent"):
        live.delete(ws, "recent")
    ws.set_setting("keep_captures_days", 0)
    assert captures(ws)[0].until == "" and live.prune(ws, parse_iso("2036-01-01T00:00:00.000Z")) == []


@pytest.mark.parametrize("file", ["trace[1].pcapng", "a.b (2).pcap", "Site.PCAPNG"])
def test_a_file_added_by_hand_is_listed_and_deleted_whatever_its_name(ws, file):
    stored(ws, "mine", utc_now())
    path = live._folder(ws) / file
    path.write_bytes(P.pcapng(tape_of_three().packets))
    name = path.stem
    assert {c.name for c in captures(ws)} == {"mine", name}
    live.delete(ws, name)
    assert not path.exists() and [c.name for c in captures(ws)] == ["mine"]


def test_a_capture_open_in_another_program_expires_later(ws, monkeypatch):
    """Windows refuses to delete a file that Wireshark shows. A new capture must not fail for that."""
    for name in ("open", "old"):
        stored(ws, name, "2026-08-01T08:00:00.000Z")
    unlink = Path.unlink

    def refuse(self, missing_ok=False):
        if self.name == "open.pcapng":
            raise PermissionError(errno.EACCES, "Permission denied")
        unlink(self, missing_ok=missing_ok)
    monkeypatch.setattr(Path, "unlink", refuse)
    assert live.prune(ws, parse_iso("2026-10-01T00:00:00.000Z")) == ["old"]
    monkeypatch.setattr(Path, "unlink", unlink)
    assert live.prune(ws, parse_iso("2026-10-01T00:00:00.000Z")) == ["open"] and captures(ws) == []


def test_the_space_of_the_captures_is_limited(ws, monkeypatch):
    tool = CaptureTool("dumpcap", Path("/usr/bin/dumpcap"))
    ws.set_setting("captures_mb", 10)
    stored(ws, "large", utc_now(), size=6_000_000)
    with pytest.raises(RuxError, match="use 6 MB of the 10 MB allowed"):
        record(ws, CapturePlan(LINK, 5, 5), tool=tool)
    monkeypatch.setattr(live.shutil, "disk_usage", lambda _path: shutil._ntuple_diskusage(10**9, 0, 10**8))
    with pytest.raises(RuxError, match="only 100 MB left"):
        record(ws, CapturePlan(LINK, 5, 2), tool=tool)


@posix
def test_two_captures_of_the_same_second_keep_both(ws, program, monkeypatch):
    monkeypatch.setattr(live, "stamp", lambda: "20260921T141320")
    names = [record(ws, CapturePlan(LINK, 1, 1), tool=program(limit=5)).name for _ in range(2)]
    assert names == ["20260921T141320-Office-network", "20260921T141320-Office-network-2"]
    assert len(captures(ws)) == 2


# Rights

def test_the_smallest_right_is_proposed_for_each_program(tmp_path, monkeypatch):
    monkeypatch.setattr(live, "_user", lambda: "claire")
    monkeypatch.setattr(privileges, "raw_packets", lambda _path: False)
    path = tmp_path / "dumpcap"
    path.write_text("")
    path.chmod(0o644)
    if sys.platform != "win32":
        monkeypatch.setattr(live, "_group", lambda _path: "wireshark")
        assert "sudo usermod -aG wireshark claire" in str(live.rights("dumpcap", path))
        path.chmod(0o755)
        monkeypatch.setattr(live.shutil, "which", lambda *_a, **_o: "/usr/sbin/dpkg-reconfigure")
        assert "dpkg-reconfigure wireshark-common" in str(live.rights("dumpcap", path))
        monkeypatch.setattr(live.shutil, "which", lambda *_a, **_o: None)
        said = str(live.rights("tcpdump", path))
        assert f"setcap cap_net_raw,cap_net_admin+ep {path.resolve()}" in said and "Every user" in said
        assert live.rights("tshark", path) is None
    monkeypatch.setattr(live.sys, "platform", "win32")
    monkeypatch.setattr(privileges, "npcap", lambda: None)
    assert "Npcap is not installed" in str(live.rights("dumpcap", path))
    monkeypatch.setattr(privileges, "npcap", lambda: privileges.PacketDriver("Npcap", "1.80", admin_only=True))
    assert live.rights("dumpcap", path) is None                 # Npcap asks for the rights itself.


def test_the_first_program_that_this_user_can_start_is_chosen(tmp_path, monkeypatch):
    installed = {"dumpcap": tmp_path / "dumpcap", "tshark": tmp_path / "tshark", "tcpdump": tmp_path / "tcpdump"}
    problems = {"dumpcap": live.Message("Join the group.")}
    monkeypatch.setattr(live, "find_tool", lambda name, _extra: installed.get(name))
    monkeypatch.setattr(live, "_reserved", lambda: None)
    monkeypatch.setattr(live, "rights", lambda name, _path: problems.get(name))
    assert live.detect().name == "tcpdump"                      # tshark would start the same dumpcap.
    del installed["tcpdump"]
    assert (live.detect().name, live.detect().usable) == ("dumpcap", False)
    del installed["dumpcap"]
    assert live.detect().name == "tshark"
    installed.clear()
    with pytest.raises(ToolError, match="No capture program is installed"):
        live.detect()


def test_a_missing_right_is_explained_before_anything_starts(ws):
    tool = CaptureTool("dumpcap", Path("/usr/bin/dumpcap"), live.Message("Join the group."))
    with pytest.raises(ToolError, match=r"Join the group\."):
        record(ws, CapturePlan(LINK, 5, 5), tool=tool)
    with pytest.raises(ToolError, match=r"Join the group\."):
        listen_neighbours(LINK, tool=tool)


# The switch of this computer

SWITCH = P.lldp("00:1c:58:00:00:00", "Gi1/0/24", name="sw-core", system="Cisco IOS Software, Version 15.0(2)SE11",
                address="192.168.42.2")
SPOKEN = P.cdp("sw-core.lab.test", "GigabitEthernet1/0/24", platform="cisco WS-C2960-24TT-L",
               address="192.168.42.2")
OTHER = P.lldp("00:1b:21:00:00:07", "eth0", name="hypervisor")


def listen(monkeypatch, tool, link=LINK, seconds=5, wait=1.0):
    monkeypatch.setattr(live, "LLDP_SECONDS", wait)
    return listen_neighbours(link, seconds=seconds, tool=tool)


@posix
@pytest.mark.parametrize("name", ["dumpcap", "tcpdump"])
def test_listening_gives_the_switch_and_the_port_of_this_computer(ws, tmp_path, program, monkeypatch, name):
    heard = listen(monkeypatch, program(name, [SWITCH, SPOKEN, FRAME], limit=30))
    assert (heard.switch.title, heard.switch.port_title, heard.switch.protocol) == ("sw-core", "Gi1/0/24", "LLDP")
    assert len(heard.neighbours) == 2 and heard.notices == [] and heard.seconds < 4
    assert [n.count for n in heard.neighbours] == [10, 10]      # 30 frames, a third of them for each protocol
    arguments = asked(tmp_path)[-1]
    assert f"not ether src {PC_CARD}" in " ".join(arguments) and "262144" in arguments
    kept = keep_neighbours(ws, heard)
    assert (kept.devices, kept.skipped) == (2, 0)
    assert device(ws, "192.168.42.2").type == "switch" and device(ws, PC).macs == [PC_CARD]
    from ruxnetmap.topology.graph import Layer, build
    graph = build(ws)
    cable, = graph.only({Layer.PHYSICAL}).edges
    ends = {graph.nodes[cable.a].title: cable.a_port, graph.nodes[cable.b].title: cable.b_port}
    assert ends == {PC: "Office network", "sw-core.lab.test": "Gi1/0/24"}
    assert str(cable.evidence[0]) == "Announced by LLDP."


@posix
def test_several_devices_on_one_cable_make_the_port_uncertain(ws, program, monkeypatch):
    heard = listen(monkeypatch, program(frames=[SWITCH, OTHER], limit=10))
    assert heard.switch is None and "the port is not certain" in str(heard.notices[0])
    keep_neighbours(ws, heard)
    assert ws.runs.links() == []


@posix
def test_silence_is_not_the_proof_that_there_is_no_switch(program, monkeypatch):
    heard = listen(monkeypatch, program(frames=[FRAME], limit=3))
    assert heard.neighbours == [] and "An unmanaged switch never does it" in str(heard.notices[0])
    with pytest.raises(RuxError, match="has no hardware address"):
        listen_neighbours(replace(LINK, mac=None), tool=program())


@posix
def test_too_many_announcements_end_the_wait(program, monkeypatch):
    monkeypatch.setattr(live, "MAX_HEARD", 5000)
    heard = listen(monkeypatch, program(frames=[SWITCH], pause=0), seconds=30, wait=30)
    assert heard.seconds < 15 and "too many announcements" in str(heard.notices[0])


def test_only_a_capture_made_here_shows_the_cable_of_this_computer(ws, tmp_path):
    tape = Tape().add(SWITCH, P.datagram(SERVER, 1, PC, 2, b"x"))
    here = stored(ws, "mine", "2026-09-21T14:13:00.000Z")
    here.write_bytes(P.pcapng(tape.packets))
    elsewhere = tmp_path / "captures"
    elsewhere.mkdir()
    for path in (here, here.with_suffix(".json")):
        shutil.copy(path, elsewhere)
    import_capture(ws, elsewhere / here.name)
    assert ws.runs.links() == []                                # Its description can be forged.
    import_capture(ws, here)
    (_, link), = ws.runs.links()
    assert (link.local, link.local_port, link.remote, link.remote_port, link.score) == (
        f"ip:{PC}", "eth0", "mac:00:1C:58:00:00:00", "Gi1/0/24", 95)
    assert claim(device(ws, "192.168.42.2"), "hostname", "LLDP system name")["score"] == 90


# The real dumpcap, fed through a named pipe: no network is captured.

@posix
@pytest.mark.skipif(shutil.which("dumpcap") is None, reason="needs dumpcap")
def test_the_real_dumpcap_accepts_our_arguments_and_our_limits(ws, tmp_path, monkeypatch):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    link, tool = replace(LINK, name=str(pipe)), CaptureTool("dumpcap", Path(shutil.which("dumpcap")))

    def feed(frames, hold=0.0):
        def run():
            try:
                with pipe.open("wb") as out:
                    out.write(P.pcap([(time.time_ns(), 0, len(f), f) for f in frames]))
                    out.flush()
                    time.sleep(hold)
            except BrokenPipeError:
                pass                                            # dumpcap reached its limit.
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread

    large = P.datagram(PC, 1, SERVER, 2, bytes(1400))
    feeding = feed([large] * 4000)
    kept = record(ws, CapturePlan(link, 20, 1, whole=True), tool=tool)
    feeding.join(5)
    assert 900_000 < kept.size < 1_100_000 and analyse(kept.files).packets == kept.packets and kept.lost == 0
    feeding = feed([large] * 4000, hold=2)
    kept = record(ws, CapturePlan(link, 1, 3, whole=True, files=3), tool=tool)
    feeding.join(5)
    assert len(kept.files) == 3 and "_00001_" not in kept.files[0].name
    feeding = feed([SWITCH], hold=4)
    heard = listen(monkeypatch, tool, link)
    feeding.join(8)
    assert heard.switch is not None and heard.switch.port_title == "Gi1/0/24"


# Hostile files

def damaged(chance, data):
    """A valid file with a few random changes, of the kinds that break a parser."""
    data = bytearray(data)
    for _ in range(chance.choice((1, 1, 2, 5, 40))):
        place = chance.randrange(len(data))
        kind = chance.randrange(6)
        if kind == 0:
            data[place] ^= 1 << chance.randrange(8)
        elif kind == 1:
            data[place:place + 4] = chance.choice((b"\xff\xff\xff\xff", bytes(4), b"\x7f\xff\xff\xff", b"\0\0\0\1"))
        elif kind == 2:
            del data[place:place + chance.randrange(1, 60)]
        elif kind == 3:
            data[place:place] = chance.randbytes(chance.randrange(1, 60))
        elif kind == 4:
            other = chance.randrange(len(data))
            data[place:place + 40] = data[other:other + 40]
        else:
            data[place] = chance.randrange(256)
        if not data:
            break
    return bytes(data)


def survive(seed, seconds=0.0, rounds=0):
    """Damage files and frames until the end. Returns the number of tries. Anything unexpected goes up."""
    chance, tape = random.Random(seed), lease(everything())
    sources = [P.pcap(tape.packets), P.pcap(tape.packets, order=">", nanoseconds=False), P.pcapng(tape.packets),
               P.pcapng(tape.packets, ">")]
    frames, end, tries = [d for *_, d in tape.packets], time.monotonic() + seconds, 0
    while tries < rounds or time.monotonic() < end:
        tries += 1
        work = Analyser()
        if tries % 2:
            data = damaged(chance, chance.choice(sources))
        else:                                                   # A sound file, with damaged packets.
            chosen = [damaged(chance, f) or b"\0" for f in chance.choices(frames, k=40)]
            link = chance.choice((1, 1, 1, 0, 101, 113, 276))
            data = P.pcap([(P.START + n * chance.randrange(1 << 20), 0, len(f), f) for n, f in enumerate(chosen)],
                          link=link)
        try:
            work.read(Capture(BytesIO(data), "hostile"))
        except ImportRejected:
            pass
        found = work.result()
        assert Analysis.load(json.loads(json.dumps(found.dump()))) == found
        assert found.packets == sum(s.packets for s in found.protocols) or found.packets == 0
        for place in (None, live.Stored("x", "2026-09-21T14:13:20.000Z", "eth0", PC_CARD, [f"{PC}/24"])):
            observe.records(found, place)
            observe.links(found, place)
        for text in (*found.notices, *(o.result for o in found.observations)):
            assert str(text)
    return tries


@pytest.mark.parametrize("seed", range(4))
def test_hostile_files_never_crash_the_reader_or_the_analysis(seed):
    assert survive(seed, rounds=250) == 250


def test_a_name_from_the_network_cannot_forge_an_interface():
    tape = Tape().add(P.lldp("00:1c:58:00:00:00", "Gi1\r\n\x1b[31m0", name="sw\u202egpj.exe\x07", system="a\0b"))
    told, = read(tape).neighbours
    assert (told.port, told.name, told.system) == ("Gi1 [31m0", "swgpj.exe", "ab")
