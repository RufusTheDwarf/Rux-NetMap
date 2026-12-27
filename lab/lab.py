#!/usr/bin/env python3
"""Isolated lab built from Linux network namespaces.

    sudo python3 lab/lab.py up          create the network and start the devices
    sudo python3 lab/lab.py run CMD     run a command as the operator workstation
    sudo python3 lab/lab.py shell       create the network, open a shell as the operator, then remove everything
    sudo python3 lab/lab.py status      list the devices
    sudo python3 lab/lab.py down        stop everything and remove it

Every interface lives inside the namespaces of the lab. None is connected to the
computer or to its network, so nothing can leave the lab or reach it from outside.
"""
from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import sim

PREFIX = "ruxlab-"
STATE = Path("/run/ruxlab")
RESOLVER = Path("/etc/netns") / f"{PREFIX}operator"   # mounted by "ip netns exec" over /etc

# The office reaches the web server and administration, not the databases nor the plant network.
FIREWALL = """
table inet lab {
  chain forward {
    type filter hook forward priority 0; policy accept;
    ct state established,related accept
    ip saddr 192.168.50.0/24 ip daddr 192.168.70.0/24 reject with icmpx type admin-prohibited
    ip saddr 192.168.50.0/24 ip daddr 192.168.60.20 tcp dport 3306 drop
  }
}
"""
SILENT = """
table inet lab {
  chain input { type filter hook input priority 0; policy drop; }
}
"""


def ip(*args: str, ns: str | None = None, check: bool = True) -> None:
    command = ["ip", *(["-n", PREFIX + ns] if ns else []), *args]
    done = subprocess.run(command, capture_output=True, text=True)
    if check and done.returncode:
        raise SystemExit(f"{' '.join(command)}: {done.stderr.strip()}")


def inside(ns: str, *command: str) -> list[str]:
    return ["ip", "netns", "exec", PREFIX + ns, *command]


def up() -> None:
    down(quiet=True)
    data = sim.catalogue()
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    for segment in data["segments"]:
        ns = f"sw-{segment}"
        ip("netns", "add", PREFIX + ns)
        # Group 0x4000 lets the bridge forward LLDP frames, as a simple cable would.
        ip("link", "add", "br0", "type", "bridge", "stp_state", "0", "group_fwd_mask", "0x4000", ns=ns)
        ip("link", "set", "br0", "up", ns=ns)
    for number, device in enumerate(data["device"]):
        ns = device["name"]
        ip("netns", "add", PREFIX + ns)
        ip("link", "set", "lo", "up", ns=ns)
        interfaces = device.get("interfaces") or {device["segment"]: device["ip"]}
        for index, (segment, address) in enumerate(interfaces.items()):
            port = f"p{number}"
            prefix = data["segments"][segment].partition("/")[2]
            ip("link", "add", f"eth{index}", "type", "veth", "peer", "name", port, "netns", f"{PREFIX}sw-{segment}",
               ns=ns)
            mac = device["mac"][:-2] + f"{int(device['mac'][-2:], 16) + index:02x}"
            ip("link", "set", f"eth{index}", "address", mac, ns=ns)
            ip("link", "set", port, "master", "br0", "up", ns=f"sw-{segment}")
            ip("addr", "add", f"{address}/{prefix}", "dev", f"eth{index}", ns=ns)
            ip("link", "set", f"eth{index}", "up", ns=ns)
        if device.get("router"):
            subprocess.run(inside(ns, "sysctl", "-qw", "net.ipv4.ip_forward=1"), check=True)
            rules(ns, FIREWALL)
        else:
            gateway = next(d for d in data["device"] if d.get("router"))["interfaces"][device["segment"]]
            ip("route", "add", "default", "via", gateway, ns=ns)
        if device.get("silent"):
            rules(ns, SILENT)
    RESOLVER.mkdir(parents=True, exist_ok=True)
    (RESOLVER / "resolv.conf").write_text(f"search {sim.DOMAIN}\nnameserver 192.168.50.1\n")
    waiting = []
    for device in data["device"]:
        if device["name"] == "operator" or device["name"].startswith("twin"):
            continue
        state = STATE / device["name"]
        state.mkdir(parents=True, exist_ok=True)
        process = subprocess.Popen(inside(device["name"], sys.executable, str(sim.HERE / "sim.py"), device["name"],
                                          "--state", str(state)), stdout=subprocess.PIPE,
                                   stderr=(state / "log").open("wb"), start_new_session=True)
        waiting.append((device["name"], process))
    for name, process in waiting:
        assert process.stdout is not None
        if process.stdout.readline().strip() != b"ready":
            raise SystemExit(f"The device {name} did not start.")
    if shutil.which("lldpd") and os.path.isdir("/run"):
        for name in ("gw-lab", "sw-core"):
            lldp(name)
    print(f"{len(data['device'])} devices on {len(data['segments'])} segments. "
          "Run a command as the operator with: lab.py run COMMAND", flush=True)


def rules(ns: str, text: str) -> None:
    subprocess.run(inside(ns, "nft", "-f", "-"), input=text, text=True, check=True)


def lldp(name: str) -> None:
    """Real LLDP announcements, when lldpd is installed."""
    folder = STATE / name
    subprocess.Popen(inside(name, "lldpd", "-d", "-u", str(folder / "lldpd.socket"), "-S", f"{name} (lab)", "-c"),
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def namespaces() -> list[str]:
    done = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True, check=True)
    return [line.split()[0] for line in done.stdout.splitlines() if line.startswith(PREFIX)]


def alive(name: str) -> bool:
    """A restart of the computer leaves names behind that no longer lead to a network."""
    return subprocess.run(["ip", "-n", name, "link", "show", "lo"], capture_output=True).returncode == 0


def down(quiet: bool = False) -> None:
    names = namespaces()
    for how in (signal.SIGTERM, signal.SIGKILL):
        found = [int(pid) for ns in names for pid in subprocess.run(
            ["ip", "netns", "pids", ns], capture_output=True, text=True).stdout.split()]
        for pid in found:
            if pid != os.getpid():
                try:
                    os.kill(pid, how)
                except ProcessLookupError:
                    pass
        if not found:
            break
        time.sleep(0.4)
    for ns in names:
        subprocess.run(["ip", "netns", "delete", ns], check=True)
    shutil.rmtree(STATE, ignore_errors=True)
    shutil.rmtree(RESOLVER, ignore_errors=True)
    if not quiet:
        print(f"{len(names)} namespaces removed.")


def shell(arguments: list[str]) -> int:
    """The whole life of the lab in one command, used by the container."""
    up()
    networks = ", ".join(sim.catalogue()["segments"].values())
    print(f"Networks: {networks}. Type exit to stop the lab.\n", flush=True)
    try:
        return subprocess.run(inside("operator", *(arguments or [os.environ.get("SHELL", "/bin/bash")]))).returncode
    finally:
        down()


def status() -> None:
    running = {name for name in namespaces() if alive(name)}
    for device in sim.catalogue()["device"]:
        state = "up" if PREFIX + device["name"] in running else "down"
        print(f"{state:5} {device['name']:14} {', '.join(sim.addresses(device)):44} {device.get('comment', '')}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("up", "down", "status"):
        commands.add_parser(command)
    for command in ("run", "shell"):
        commands.add_parser(command).add_argument("arguments", nargs=argparse.REMAINDER)
    options = parser.parse_args()
    if not sys.platform.startswith("linux") or os.geteuid():
        parser.error("network namespaces need Linux and root")
    if options.command in ("run", "shell"):
        # Ctrl+C belongs to the command. A handler, unlike SIG_IGN, is not inherited by it.
        signal.signal(signal.SIGINT, lambda *_: None)
    if options.command == "run":
        return subprocess.run(inside("operator", *options.arguments)).returncode
    if options.command == "shell":
        return shell(options.arguments)
    {"up": up, "down": down, "status": status}[options.command]()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
