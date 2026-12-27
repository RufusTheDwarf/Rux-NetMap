"""Write office.pcap, a synthetic capture of the demonstration network.

    python lab/captures/make.py

Five minutes on the port of a switch, with a few problems to find. Every frame is built here, from a fixed seed:
no packet of a real network, no content, and the same file at each run. Open it in the demonstration workspace.
"""
from __future__ import annotations

import random
import sys
import tomllib
from ipaddress import ip_address
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))

import packets as P  # noqa: E402

DEVICES = {d["name"]: d for d in tomllib.loads(
    (ROOT / "src/ruxnetmap/data/demo.toml").read_text("utf-8"))["device"] if d["name"]}
IP = {name: d["ips"][0] for name, d in DEVICES.items()}
CARDS = {ip: d["mac"] for d in DEVICES.values() for ip in d["ips"]}
GATEWAY, FILES, WEB, DATABASE = IP["fw-01"], IP["files-01"], IP["web-01"], IP["db-01"]
CLOUD = "203.0.113.20"
MINUTES = 5


def card(ip: str) -> str:
    """The capture is made in the offices, so everything else arrives by the firewall."""
    address = ip_address(ip)
    if address.is_multicast:
        return "01:00:5e:" + bytes([address.packed[-3] & 0x7F, *address.packed[-2:]]).hex(":")
    if ip == "255.255.255.255":
        return P.EVERYONE
    return CARDS[ip] if ip in CARDS and ip.startswith("10.42.10.") else CARDS[GATEWAY]


def question(tape: P.Tape, client: str, name: str, number: int, *addresses: str, code: int = 0, delay: float = 1.2,
             server: str = GATEWAY) -> None:
    port, asked = 40_000 + number, P.dns_name(name) + b"\0\1\0\1"
    head = number.to_bytes(2) + b"\1\0\0\1\0\0\0\0\0\0"
    tape.add(P.datagram(client, port, server, 53, head + asked), after=delay)
    if addresses or code:
        records = tuple(P.record(name, 1, P.raw_ip(a)) for a in addresses)
        tape.add(P.datagram(server, 53, client, port, P.dns_answer(name, 1, number, records, code)))


def transfer(tape: P.Tape, chance: random.Random, client: str, server: str, port: int, source: int, blocks: int,
             lost: float = 0.0, opening: tuple[bytes, bytes] | None = None) -> None:
    """One connection. A lost segment is sent again after the silence of the receiver."""
    talk = P.Session(tape, client, server, port, source, trip=chance.uniform(0.4, 1.4)).open()
    if opening:
        talk.send("client", opening[0]).send("server", opening[1])
    for _ in range(blocks):
        talk.send("client", bytes(chance.randrange(80, 400)))
        before = talk.next["server"]
        talk.send("server", bytes(1448 * chance.randrange(2, 7)))
        if chance.random() < lost:
            tape.wait(chance.uniform(180, 320))
            talk.segment("server", "PA", bytes(1448), seq=before)
            talk.segment("client")
        tape.wait(chance.uniform(20, 900))
    talk.close()


def scenes(chance: random.Random) -> list[P.Tape]:
    """Each exchange has its own tape. They are mixed by date afterwards."""
    found: list[P.Tape] = []

    def scene(second: float) -> P.Tape:
        found.append(P.Tape(P.START + int(second * P.SECOND)))
        return found[-1]
    switch, port = DEVICES["sw-office"], "Gi1/0/1"
    for second in range(4, 60 * MINUTES, 30):
        scene(second).add(P.lldp(switch["mac"], port, name="sw-office", address=IP["sw-office"], vlan=10,
                                 system="Cisco IOS Software, C2960X Software, Version 15.2(7)E8"))
    for second in range(0, 60 * MINUTES, 2):
        scene(second + 0.31).add(P.stp(DEVICES["sw-core"]["mac"], switch["mac"], priority=4096))
    # A printer that was removed, and that one computer still looks for.
    for second in range(12, 60 * MINUTES, 6):
        scene(second).add(P.arp(1, card(IP["pc-accounting-02"]), IP["pc-accounting-02"], "10.42.10.99"))
    names = (("files-01", FILES), ("web-01", WEB), ("dc-01", IP["dc-01"]), ("db-01", DATABASE))
    for number in range(90):
        client = IP[
            chance.choice(("pc-accounting-01", "pc-accounting-02", "pc-sales-01", "pc-sales-02", "admin-01"))
        ]
        name, address = chance.choice(names)
        tape = scene(chance.uniform(0, 60 * MINUTES))
        if number % 9 == 0:
            question(tape, client, "wpad.atelier.example", number, code=3)
        elif number % 13 == 0:
            question(tape, client, f"{name}.atelier.example", number)              # never answered
        else:
            question(tape, client, f"{name}.atelier.example", number, address, delay=chance.uniform(0.4, 3.5))
    hello = P.client_hello("web-01.atelier.example", protocols=("h2",)), P.server_hello(0x0304, "h2")
    for number in range(14):
        client = IP[chance.choice(("pc-sales-01", "pc-sales-02", "admin-01"))]
        transfer(scene(chance.uniform(1, 260)), chance, client, WEB, 443, 51_000 + number, chance.randrange(1, 5),
                 opening=hello)
    # The large copies of the accounting department cross a link that loses packets.
    transfer(scene(20), chance, IP["pc-accounting-01"], FILES, 445, 52_001, 60, lost=0.02)
    transfer(scene(48), chance, IP["pc-accounting-02"], FILES, 445, 52_002, 60, lost=0.35)
    transfer(scene(70), chance, IP["phone-reception"], CLOUD, 443, 53_000, 4,
             opening=(P.client_hello("voice.example", versions=(0x0303,)), P.server_hello(0x0303)))
    telnet = P.Session(scene(95), IP["admin-01"], IP["sw-workshop"], 23, 54_000).open()
    telnet.send("server", b"\xff\xfb\1\xff\xfb\3").send("client", b"\xff\xfd\1\xff\xfd\3").close()
    refused = scene(130)
    talk = P.Session(refused, IP["pc-sales-02"], WEB, 8080, 54_100)
    talk.segment("client", "S")
    talk.segment("server", "RA", seq=0)
    for delay in (0, 1, 3, 7):                                                      # filtered by the firewall
        P.Session(scene(150 + delay), IP["pc-sales-01"], DATABASE, 5432, 54_200).segment("client", "S")
    laptop, mac = DEVICES["laptop-07"], DEVICES["laptop-07"]["mac"]
    lease = {"mask": "255.255.255.0", "gateway": GATEWAY, "dns": GATEWAY, "domain": "atelier.example",
             "lease": 86_400, "server": GATEWAY}
    tape = scene(180)
    for kind, reply in ((1, False), (2, True), (3, False), (5, True)):
        body = P.dhcp(kind, mac, reply=True, offered=laptop["ips"][0], **lease) if reply else P.dhcp(
            kind, mac, hostname="laptop-07", vendor="MSFT 5.0",
            **({"requested": laptop["ips"][0]} if kind == 3 else {}))
        source, target = (GATEWAY, "255.255.255.255") if reply else ("0.0.0.0", "255.255.255.255")
        frame = P.datagram(source, 67 if reply else 68, target, 68 if reply else 67, body)
        tape.add(frame if reply else frame[:6] + P.raw_mac(mac) + frame[12:], after=4)
    ipp = P.record("_ipp._tcp.local", 12, P.dns_name("printer-1f._ipp._tcp.local"))
    scene(200).add(P.datagram(IP["printer-1f"], 5353, "224.0.0.251", 5353, P.announcement(ipp)))
    return found


def build() -> bytes:
    P.card = card
    frames = sorted((p for tape in scenes(random.Random(7)) for p in tape.packets), key=lambda p: p[0])
    kept = P.Tape()
    kept.packets = frames
    return P.pcap(kept.cut(128).packets, snap=128)


if __name__ == "__main__":
    target = Path(__file__).with_name("office.pcap")
    target.write_bytes(build())
    print(f"{target}: {target.stat().st_size} bytes")
