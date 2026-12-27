#!/usr/bin/env python3
"""Services of one simulated device. Run by lab.py inside the network namespace of the device.

The answers follow the public specification of each protocol closely enough to be
recognised. No service accepts a login, stores data or executes anything.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tomllib
from ipaddress import ip_address, ip_network
from pathlib import Path

HERE = Path(__file__).resolve().parent
DOMAIN = "lab.test"


def catalogue() -> dict:
    return tomllib.loads((HERE / "devices.toml").read_text("utf-8"))


def addresses(device: dict) -> list[str]:
    return [device["ip"]] if "ip" in device else list(device.get("interfaces", {}).values())


# Certificates

def certificate(folder: Path, spec: dict) -> tuple[Path, Path]:
    """Self-signed certificate valid from 400 days ago until `days` from now."""
    cert, key = folder / f"{spec['port']}.pem", folder / f"{spec['port']}.key"
    if cert.exists():
        return cert, key
    names = spec.get("names", [spec["cn"]])
    alternative = ",".join(f"DNS:{n}" for n in names)
    from datetime import UTC, datetime, timedelta
    start, end = datetime.now(UTC) - timedelta(days=400), datetime.now(UTC) + timedelta(days=spec["days"])
    config = folder / f"{spec['port']}.cnf"
    config.write_text(
        "[ca]\ndefault_ca=lab\n[lab]\ndatabase=index.txt\nserial=serial\nnew_certs_dir=.\ndefault_md=sha256\n"
        "policy=any\nx509_extensions=ext\n[any]\ncommonName=supplied\norganizationName=optional\n"
        f"[ext]\nsubjectAltName={alternative}\nbasicConstraints=CA:FALSE\n[req]\ndistinguished_name=dn\n[dn]\n")
    (folder / "index.txt").write_text("")
    (folder / "serial").write_text(f"{spec['port']:08x}\n")

    def run(*args: str) -> None:
        subprocess.run(["openssl", *args], cwd=folder, check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key.name, "-out", "r.csr", "-config",
        config.name, "-subj", f"/O=Rux Lab/CN={spec['cn']}")
    run("ca", "-batch", "-selfsign", "-config", config.name, "-in", "r.csr", "-keyfile", key.name, "-out",
        cert.name, "-startdate", f"{start:%Y%m%d%H%M%SZ}", "-enddate", f"{end:%Y%m%d%H%M%SZ}", "-notext")
    return cert, key


# TCP services

async def read_request(reader: asyncio.StreamReader, limit: float = 5) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(4096), limit)
    except (TimeoutError, ConnectionError, ssl.SSLError):
        return b""


def service(handler):
    async def run(reader, writer):
        try:
            await handler(reader, writer)
            await writer.drain()
        except (ConnectionError, TimeoutError, ssl.SSLError):
            pass
        finally:
            writer.close()
    return run


def greeting(text: bytes):
    @service
    async def handler(reader, writer):
        writer.write(text)
        await writer.drain()
        await read_request(reader)
    return handler


@service
async def nothing(reader, writer):
    await read_request(reader, 3)


def telnet(text: str):
    @service
    async def handler(reader, writer):
        writer.write(b"\xff\xfb\x01\xff\xfb\x03\xff\xfd\x18" + text.encode())
        await writer.drain()
        await read_request(reader)
    return handler


def web(spec: dict, upnp: dict | None, address: str):
    @service
    async def handler(reader, writer):
        request = await read_request(reader)
        match = re.match(rb"(GET|HEAD|OPTIONS|POST) (\S+)", request)
        if not match:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nCache-Control: no-store\r\nConnection: close\r\n"
                         b"Content-Length: 0\r\n\r\n")
            return
        status, extra = "200 OK", ""
        body = f"<html><head><title>{spec['title']}</title></head><body>Synthetic lab page</body></html>".encode()
        kind = "text/html"
        if match[2] == b"/description.xml" and upnp:
            body, kind = description(upnp).encode(), "text/xml"
        elif match[2] != b"/":
            status, body = "404 Not Found", b""
        elif "realm" in spec:
            status, extra, body = "401 Unauthorized", f'WWW-Authenticate: Basic realm="{spec["realm"]}"\r\n', b""
        server = f"Server: {spec['server']}\r\n" if spec.get("server") else ""
        head = (f"HTTP/1.1 {status}\r\nCache-Control: no-store\r\n{server}{extra}Content-Type: {kind}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
        writer.write(head.encode() + (b"" if match[1] == b"HEAD" else body))
    return handler


def description(upnp: dict) -> str:
    return ('<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major>'
            f"<minor>0</minor></specVersion><device><deviceType>{upnp['type']}</deviceType>"
            f"<friendlyName>{upnp['friendly']}</friendlyName><manufacturer>{upnp['manufacturer']}</manufacturer>"
            f"<modelName>{upnp['model']}</modelName><modelNumber>{upnp['number']}</modelNumber>"
            f"<serialNumber>{upnp['serial']}</serialNumber>"
            "<UDN>uuid:4c414200-0000-4000-8000-000000000001</UDN></device></root>")


def ssh(spec: dict):
    """Identification and algorithm list, then the connection is closed before any key exchange."""
    weak = spec.get("weak")
    lists = ["curve25519-sha256,ecdh-sha2-nistp256" + (",diffie-hellman-group1-sha1" if weak else ""),
             "ssh-ed25519,rsa-sha2-512" + (",ssh-dss" if weak else ""), *2 * [
                 "aes256-gcm@openssh.com,aes128-ctr" + (",3des-cbc" if weak else "")],
             *2 * ["hmac-sha2-256" + (",hmac-md5" if weak else "")], "none", "none", "", ""]
    body = b"\x14" + bytes(16) + b"".join(struct.pack("!I", len(x)) + x.encode() for x in lists) + b"\0" + bytes(4)
    padding = 8 - (len(body) + 5) % 8 + 8
    packet = struct.pack("!IB", len(body) + padding + 1, padding) + body + bytes(padding)

    @service
    async def handler(reader, writer):
        writer.write(spec["banner"].encode() + b"\r\n")
        await writer.drain()
        if (await read_request(reader)).startswith(b"SSH-"):
            writer.write(packet)
            await writer.drain()
            await read_request(reader, 2)
    return handler


def mysql(version: str):
    payload = (b"\x0a" + version.encode() + b"\0" + struct.pack("<I", 42) + b"labsalt1\0" + b"\xff\xff\xff\x02\x00"
               + b"\xff\xdf\x15" + bytes(10) + b"labsalt12345\0" + b"caching_sha2_password\0")
    return greeting(struct.pack("<I", len(payload))[:3] + b"\0" + payload)


def redis(version: str):
    @service
    async def handler(reader, writer):
        while request := (await read_request(reader)).upper():
            if b"INFO" in request:
                text = f"# Server\r\nredis_version:{version}\r\nredis_mode:standalone\r\nos:Linux 6.8.0 x86_64\r\n"
                writer.write(f"${len(text)}\r\n{text}\r\n".encode())
            elif b"PING" in request:
                writer.write(b"+PONG\r\n")
            else:
                writer.write(b"-ERR unknown command\r\n")
            await writer.drain()
    return handler


@service
async def rdp(reader, writer):
    """Accepts the legacy security layer only, as a computer without network level authentication."""
    request = await read_request(reader)
    if len(request) < 11 or request[0] != 3:
        return
    wanted = struct.unpack_from("<I", request, len(request) - 4)[0] if request[-8:-7] == b"\x01" else 0
    answer = struct.pack("<BBHI", 2, 0, 8, 0) if not wanted else struct.pack("<BBHI", 3, 0, 8, 2)
    writer.write(struct.pack("!BBH", 3, 0, 19) + b"\x0e\xd0\x00\x00\x12\x34\x00" + answer)


# UDP services

class Datagrams(asyncio.DatagramProtocol):
    def __init__(self, answer):
        self.answer = answer

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, sender):
        try:
            replies = self.answer(data, sender)
        except (ValueError, IndexError, struct.error):
            return
        for reply in replies or ():
            self.transport.sendto(reply, sender)


def name(text: str) -> bytes:
    return b"".join(bytes([len(x)]) + x.encode() for x in text.rstrip(".").split(".")) + b"\0"


def record(owner: str, kind: int, data: bytes, ttl: int = 120, unique: bool = False) -> bytes:
    return name(owner) + struct.pack("!HHIH", kind, 0x8001 if unique else 1, ttl, len(data)) + data


def question(data: bytes, offset: int) -> tuple[str, int, int]:
    labels = []
    while size := data[offset]:
        if size & 0xC0:
            raise ValueError("compressed question")
        labels.append(data[offset + 1:offset + 1 + size].decode())
        offset += size + 1
    kind = struct.unpack_from("!H", data, offset + 1)[0]
    return ".".join(labels), kind, offset + 5


def dns(devices: list[dict]):
    """Authoritative for the lab. Declares recursion, and never forwards anything."""
    forward, backward = {}, {}
    for device in devices:
        if device["name"].startswith("twin") or device.get("silent"):
            continue
        for address in addresses(device):
            forward.setdefault(f"{device['name']}.{DOMAIN}", address)
            backward[ip_address(address).reverse_pointer] = f"{device['name']}.{DOMAIN}"
    # A name that points to another address, to exercise the consistency check.
    backward[ip_address("192.168.50.30").reverse_pointer] = f"old-camera.{DOMAIN}"
    forward[f"old-camera.{DOMAIN}"] = "192.168.50.31"

    def answer(data, sender):
        ident, flags, count = struct.unpack_from("!HHH", data)
        if flags & 0x8000 or count != 1:
            return []
        asked, kind, end = question(data, 12)
        found = b""
        if kind == 1 and asked.lower() in forward:
            found = record(asked, 1, ip_address(forward[asked.lower()]).packed)
        elif kind == 12 and asked.lower() in backward:
            found = record(asked, 12, name(backward[asked.lower()]))
        exists = found or asked.lower() in forward
        header = struct.pack("!6H", ident, 0x8580 | (0 if exists else 3), 1, 1 if found else 0, 0, 0)
        return [header + data[12:end] + found]
    return answer


def netbios(spec: dict, mac: str):
    def answer(data, sender):
        if len(data) < 50 or struct.unpack_from("!H", data, 46)[0] != 0x21:
            return []
        entries = [(spec["name"], 0, 4), (spec["workgroup"], 0, 0x84), (spec["name"], 0x20, 4)]
        body = bytes([len(entries)]) + b"".join(n.encode().ljust(15) + bytes([s, f, 0]) for n, s, f in entries)
        body += bytes.fromhex(mac.replace(":", "")) + bytes(40)
        return [data[:2] + struct.pack("!5H", 0x8400, 0, 1, 0, 0) + data[12:46]
                + struct.pack("!HHIH", 0x21, 1, 0, len(body)) + body]
    return answer


def mdns(device: dict, address: str):
    host = f"{device['name']}.local"
    records: list[tuple[str, int, bytes]] = [(host, 1, ip_address(address).packed)]
    for entry in device["mdns"]:
        kind, instance = f"{entry['type']}.local", f"{device['name']}.{entry['type']}.local"
        records.append(("_services._dns-sd._udp.local", 12, name(kind)))
        records.append((kind, 12, name(instance)))
        if entry["port"]:
            records.append((instance, 33, struct.pack("!HHH", 0, 0, entry["port"]) + name(host)))
        text = b"".join(bytes([len(x)]) + x for k, v in entry.get("txt", {}).items() for x in [f"{k}={v}".encode()])
        records.append((instance, 16, text or b"\0"))

    def answer(data, sender):
        ident, flags, count = struct.unpack_from("!HHH", data)
        if flags & 0x8000:
            return []
        offset, found, extra = 12, [], []
        for _ in range(count):
            asked, kind, offset = question(data, offset)
            for owner, own_kind, value in records:
                if owner.lower() == asked.lower() and kind in (own_kind, 255):
                    found.append(record(owner, own_kind, value))
                    if own_kind in (12, 33):
                        extra.append(record(*records[0][:2], records[0][2], unique=True))
        if not found:
            return []
        extra = extra[:1]
        return [struct.pack("!6H", ident, 0x8400, 0, len(found), 0, len(extra)) + b"".join(found + extra)]
    return answer


def ssdp(upnp: dict, address: str, port: int):
    def answer(data, sender):
        text = data.decode("ascii", "replace")
        if not text.startswith("M-SEARCH"):
            return []
        match = re.search(r"^ST:\s*(\S+)", text, re.M | re.I)
        wanted = match[1] if match else ""
        kinds = ["upnp:rootdevice", upnp["type"]] if wanted == "ssdp:all" else ["upnp:rootdevice"] \
            if wanted == "upnp:rootdevice" else []
        return [(f"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\n"
                 f"LOCATION: http://{address}:{port}/description.xml\r\nSERVER: {upnp['server']}\r\nST: {kind}\r\n"
                 f"USN: uuid:4c414200-0000-4000-8000-000000000001::{kind}\r\n\r\n").encode() for kind in kinds]
    return answer


# Start

def multicast(group: str, port: int, address: str) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("", port))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                    socket.inet_aton(group) + socket.inet_aton(address))
    sock.setblocking(False)
    return sock


async def serve(device: dict, folder: Path) -> None:
    loop = asyncio.get_running_loop()
    address = addresses(device)[0]
    upnp = device.get("upnp")

    async def tcp(port: int, handler, context: ssl.SSLContext | None = None) -> None:
        await asyncio.start_server(handler, "0.0.0.0", port, ssl=context)

    async def udp(port: int, answer) -> None:
        await loop.create_datagram_endpoint(lambda: Datagrams(answer), ("0.0.0.0", port))

    for port in device.get("open", ()):
        await tcp(port, nothing)
    if "http" in device:
        await tcp(device["http"]["port"], web(device["http"], upnp, address))
    if "https" in device:
        cert, key = certificate(folder, device["https"])
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        await tcp(device["https"]["port"], web(device["https"], upnp, address), context)
    if "ssh" in device and not (device["ssh"].get("real") and start_sshd(folder)):
        await tcp(22, ssh(device["ssh"]))
    for key, port, build in (("ftp", 21, lambda x: greeting(x.encode() + b"\r\n")), ("telnet", 23, telnet),
                             ("mysql", 3306, mysql), ("redis", 6379, redis)):
        if key in device:
            await tcp(port, build(device[key]))
    if device.get("rdp"):
        await tcp(3389, rdp)
    if device.get("dns"):
        await udp(53, dns(catalogue()["device"]))
    if "netbios" in device:
        await udp(137, netbios(device["netbios"], device["mac"]))
    if "mdns" in device:
        await loop.create_datagram_endpoint(lambda: Datagrams(mdns(device, address)),
                                            sock=multicast("224.0.0.251", 5353, address))
    if upnp:
        await loop.create_datagram_endpoint(lambda: Datagrams(ssdp(upnp, address, device["http"]["port"])),
                                            sock=multicast("239.255.255.250", 1900, address))
    if "snmp" in device:
        start_snmpd(folder, device)
    print("ready", flush=True)
    await asyncio.Event().wait()


def start_sshd(folder: Path) -> bool:
    """A real OpenSSH server that refuses every authentication, when one is installed."""
    program = next((p for p in ("/usr/sbin/sshd", "/usr/bin/sshd") if os.access(p, os.X_OK)), None)
    if program is None:
        return False
    key = folder / "host_ed25519"
    if not key.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    config = folder / "sshd_config"
    config.write_text(f"Port 22\nHostKey {key}\nPidFile none\nPasswordAuthentication no\nPubkeyAuthentication no\n"
                      "KbdInteractiveAuthentication no\nUsePAM no\nPermitRootLogin no\n")
    Path("/run/sshd").mkdir(exist_ok=True)
    subprocess.Popen([program, "-D", "-f", str(config)], stderr=subprocess.DEVNULL)
    return True


def start_snmpd(folder: Path, device: dict) -> None:
    """A real SNMPv3 agent, when Net-SNMP is installed. The account only exists in the lab."""
    if not os.access("/usr/sbin/snmpd", os.X_OK):
        return
    config = folder / "snmpd.conf"
    config.write_text("agentaddress udp:161\ncreateUser labreader SHA-256 lab-auth-only AES lab-priv-only\n"
                      "rouser labreader authpriv\nsysName {}\nsysDescr {}\nsysObjectID {}\nsysLocation Lab rack 1\n"
                      .format(device["name"], device["snmp"]["descr"], device["snmp"]["object"]))
    subprocess.Popen(["/usr/sbin/snmpd", "-f", "-Lo", "-C", "-c", str(config), "-p", str(folder / "snmpd.pid"),
                      "-I", "-smux"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     env={**os.environ, "SNMP_PERSISTENT_DIR": str(folder)})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device")
    parser.add_argument("--state", type=Path, required=True, help="folder for keys and certificates")
    options = parser.parse_args()
    device = next((d for d in catalogue()["device"] if d["name"] == options.device), None)
    if device is None:
        parser.error("unknown device")
    options.state.mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    asyncio.run(serve(device, options.state))
    return 0


def segment_of(address: str) -> str:
    return next(n for n, net in catalogue()["segments"].items() if ip_address(address) in ip_network(net))


if __name__ == "__main__":
    raise SystemExit(main())
