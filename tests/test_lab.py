"""The complete program against the isolated laboratory.

    sudo python -m pytest -m lab

It needs Linux, root, iproute2 and nftables. The laboratory is started when it is not running, and
only then stopped at the end. Nothing leaves its network namespaces.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from shutil import which

import pytest

LAB = Path(__file__).resolve().parent.parent / "lab"
READY = sys.platform.startswith("linux") and os.geteuid() == 0 and all(map(which, ("ip", "nft", "openssl")))
pytestmark = [pytest.mark.lab, pytest.mark.timeout(240),
              pytest.mark.skipif(not READY, reason="needs Linux, root, iproute2, nftables and openssl")]
DEVICES = {d["name"]: d for d in tomllib.loads((LAB / "devices.toml").read_text("utf-8"))["device"]}
OFFICE = "192.168.50.0/24"
OPERATOR = "192.168.50.100"


def lab(*arguments, **options):
    return subprocess.run([sys.executable, str(LAB / "lab.py"), *arguments], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=200, **options)


@pytest.fixture(scope="module")
def running():
    alone = " down " in f" {lab('status').stdout}".replace("\n", " ")
    if alone:
        assert lab("up").returncode == 0
    yield
    if alone:
        lab("down")


class Operator:
    """The command line, run on the workstation of the laboratory."""

    def __init__(self, home):
        self.env = os.environ | {"RUX_HOME": str(home), "RUX_LANG": "en"}

    def command(self, *arguments):
        return [sys.executable, str(LAB / "lab.py"), "run", sys.executable, "-m", "ruxnetmap", *arguments]

    def __call__(self, *arguments, code=0):
        done = subprocess.run([*self.command(*arguments), "--json"], env=self.env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=200)
        assert done.returncode == code, done.stderr[-1500:]
        return json.loads(done.stdout)["data"]


@pytest.fixture
def office(running, tmp_path):
    found = Operator(tmp_path)
    found("workspace", "create", "Office", "--scope", OFFICE)
    return found


@pytest.fixture(scope="module")
def site(running, tmp_path_factory):
    """The three segments after a standard inventory. Nmap is used when it is installed."""
    found = Operator(tmp_path_factory.mktemp("site"))
    found(
        "workspace", "create", "Site", "--scope", OFFICE, "--scope", "192.168.60.0/24", "--scope", "192.168.70.0/24"
    )
    targets = [ip for d in DEVICES.values() for ip in ([d["ip"]] if "ip" in d else d["interfaces"].values())]
    found("discover", *dict.fromkeys(targets), "--profile", "standard", "--yes")
    return found


def packets(name, action):
    """Packets received from the operator by one device while the action runs."""
    count = ["ip", "netns", "exec", f"ruxlab-{name}", "nft"]
    subprocess.run(
        [
            *count,
            "add table inet watch; add chain inet watch seen { type filter hook input priority -10; "
            f"}} ; add rule inet watch seen ip saddr {OPERATOR} counter",
        ],
        check=True,
    )
    try:
        action()
        text = subprocess.run(
            [*count, "-j", "list", "table", "inet", "watch"], check=True, capture_output=True
        ).stdout
        return next(e["counter"]["packets"] for item in json.loads(text)["nftables"] if "rule" in item
                    for e in item["rule"]["expr"] if "counter" in e)
    finally:
        subprocess.run([*count, "delete", "table", "inet", "watch"], check=True)


def test_a_quick_discovery_finds_every_device_of_the_segment(office):
    office("discover", "--profile", "quick", "--yes")
    found = {d["address"]: d for d in office("inventory")["devices"]}
    expected = {d["ip"]: d for d in DEVICES.values() if d.get("segment") == "office"} | {
        "192.168.50.1": DEVICES["gw-lab"]}
    assert set(found) == set(expected)
    twins = {DEVICES["twin-a"]["mac"].upper(), DEVICES["twin-b"]["mac"].upper()}
    for ip, device in found.items():
        assert set(device["macs"]) & (twins if ip == "192.168.50.77" else {expected[ip]["mac"].upper()}), ip
    assert {f["rule"] for f in office("findings")["findings"]} >= {"duplicate-ip"}


def test_nothing_is_sent_outside_the_perimeter(office):
    assert packets("web-01", lambda: office("discover", "--profile", "quick", "--yes")) == 0
    assert packets("web-01", lambda: office("discover", "192.168.60.10", "--yes", code=3)) == 0
    assert packets("nas-01", lambda: office("discover", "192.168.50.10", "--yes")) > 0
    assert packets("nas-01", lambda: office("discover", "192.168.50.10", "--dry-run")) == 0


def test_devices_are_identified_with_their_evidence(site):
    found = {d["name"].split(".")[0].lower(): d for d in site("inventory")["devices"]}
    kinds = {name: found[name]["type"] for name in ("gw-lab", "nas-01", "printer-2f", "pc-reception")}
    assert kinds == {"gw-lab": "router", "nas-01": "nas", "printer-2f": "printer", "pc-reception": "desktop"}
    assert found["nas-01"]["model"] == "DS920+" and found["web-01"]["system"].startswith("Ubuntu")
    assert set(found["gw-lab"]["addresses"]) == {"192.168.50.1", "192.168.60.1", "192.168.70.1"}
    assert "plc-01" not in found, "the firewall protects the controller, so it cannot be known"


def test_the_audit_finds_what_was_prepared(site):
    found = {(f["rule"], f["device"]["name"].split(".")[0].lower()) for f in site("findings")["findings"]}
    assert found >= {("tls-expired", "nas-01"), ("tls-expiring", "web-01"), ("http-login", "old-camera"),
                     ("ssh-weak", "gw-lab"), ("duplicate-ip", "")}


def test_the_map_places_each_device_in_its_segment(site):
    text = subprocess.run(
        [*site.command("topology")], env=site.env, capture_output=True, text=True, check=True
    ).stdout
    servers = text.split("192.168.60.0/24", 1)[1].split("192.168.70.0/24")[0]
    assert all(name in servers for name in ("web-01", "db-01", "sw-core")) and "nas-01" not in servers


def test_an_interrupted_scan_keeps_what_it_found(office):
    scan = subprocess.Popen([*office.command("discover", "--profile", "standard", "--yes")], env=office.env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            start_new_session=True)
    time.sleep(5)
    os.killpg(scan.pid, signal.SIGINT)
    output, _nothing = scan.communicate(timeout=60)
    assert scan.returncode not in (0, -signal.SIGINT), output[-800:]
    run = office("runs")["runs"][0]
    assert run["status"] == "cancelled" and office("inventory")["total"] >= 5


def test_diagnostics_tell_a_refusal_from_a_silence(site):
    def verdicts(*arguments):
        done = subprocess.run(
            [*site.command("diagnostics", *arguments), "--json"],
            env=site.env,
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
        )
        return {s["id"]: s["verdict"] for s in json.loads(done.stdout)["data"]["steps"]}
    assert verdicts("certificate", "nas-01.lab.test:5001")["certificate"] == "failed"
    assert verdicts("device", "192.168.60.10")["echo"] == "ok"
    assert verdicts("device", "192.168.70.5")["echo"] == "failed", "the router announces its refusal"
    assert verdicts("duplicate", "192.168.50.77")["neighbour"] == "failed"
