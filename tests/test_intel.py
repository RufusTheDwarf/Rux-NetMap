"""Identity, evidence, classification: the parts that must never invent anything."""
import pytest

from ruxnetmap.core.errors import StorageError
from ruxnetmap.core.inventory import DeviceType, Presence
from ruxnetmap.core.model import Level, PortState
from ruxnetmap.intel import osnames
from ruxnetmap.intel.classify import _default, classify
from ruxnetmap.intel.correlate import Correlator
from ruxnetmap.intel.oui import maker
from ruxnetmap.intel.resolve import Claim, generic_name, resolve
from ruxnetmap.storage.workspace import Workspaces
from scenario import Timeline

MAC_A, MAC_B, MAC_C = "00:11:32:00:00:0A", "00:03:93:00:00:0B", "00:50:56:00:00:0C"
RANDOM = "DA:A1:19:00:00:01"


@pytest.fixture
def t(tmp_path):
    workspace = Workspaces(tmp_path).create("Lab")
    yield Timeline(workspace)
    workspace.close()


# Identity

def test_empty_network(t):
    summary = t.run()
    assert (summary.seen, summary.new, summary.missing, t.devices()) == ([], [], [], [])


def test_dhcp_move_keeps_the_device_and_its_history(t):
    t.run(t.host("192.168.42.10", MAC_A, "nas.lan"))
    first = t.only()
    t.run(t.host("192.168.42.77", MAC_A, "nas.lan"))
    moved = t.only()
    assert moved.id == first.id and moved.ips == ["192.168.42.77"]
    assert [(a.ip, a.current) for a in sorted(moved.addresses, key=lambda a: a.ip)] == [
        ("192.168.42.10", False), ("192.168.42.77", True)]
    assert t.kinds() == ["address.added", "address.removed"]


def test_address_reused_by_another_card_is_another_device(t):
    t.run(t.host("192.168.42.10", MAC_A))
    t.run(t.host("192.168.42.10", MAC_B))
    old, new = sorted(t.devices(), key=lambda d: d.first_seen)
    assert old.id != new.id
    assert (old.presence, new.presence) == (Presence.NOT_OBSERVED, Presence.OBSERVED)
    assert t.ws.inventory.find("192.168.42.10").id == new.id


def test_ipv4_and_ipv6_of_one_card_are_one_device(t):
    t.run(t.host("192.168.42.10", MAC_A), t.host("fd00::10", MAC_A), t.host("fe80::211:32ff:fe00:a", MAC_A))
    device = t.only()
    assert len(device.ips) == 3 and device.ip == "192.168.42.10"


def test_ipv6_only_device_without_any_other_information(t):
    t.run(t.host("fd00::99"))
    device = t.only()
    assert (device.ip, device.title, device.type, device.macs) == ("fd00::99", "fd00::99", DeviceType.UNKNOWN, [])


def test_random_addresses_are_never_merged_silently(t):
    t.run(t.host("192.168.42.30", RANDOM, "phone.local", source="mdns", method="host record"))
    t.run(t.host("192.168.42.31", "D6:00:00:00:00:02", "phone.local", source="mdns", method="host record"))
    assert len(t.devices()) == 2
    (a, b, reason, _), = t.ws.inventory.suggestions()
    assert {a, b} == {d.id for d in t.devices()} and "same name" in reason
    t.ws.inventory.dismiss_suggestion(a, b)
    assert t.ws.inventory.suggestions() == []


def test_a_stable_random_address_still_identifies_a_device(t):
    t.run(t.host("192.168.42.30", RANDOM))
    t.run(t.host("192.168.42.31", RANDOM))
    assert t.only().ips == ["192.168.42.31"]


def test_docker_addresses_follow_the_ip_and_not_the_container(t):
    t.run(t.host("172.17.0.2", "02:42:AC:11:00:02", "web"))
    assert t.ws.db.value("SELECT count(*) FROM device_keys WHERE key LIKE '%02:42%'") == 0


def test_virtual_router_address_is_not_a_device_identity(t):
    vrrp = "00:00:5E:00:01:01"
    t.run(t.host("192.168.42.1", vrrp), t.host("192.168.42.2", MAC_A), t.host("192.168.42.3", MAC_B))
    assert len(t.devices()) == 3


def test_one_card_with_contradictory_machines_is_a_proxy(t):
    """A Wi-Fi repeater can present its own address for every client behind it."""
    t.run(t.host("192.168.42.40", MAC_A, "camera"), t.host("192.168.42.41", MAC_A, "tablet"),
          t.host("192.168.42.42", MAC_A, "tablet"))
    assert sorted(len(d.ips) for d in t.devices()) == [1, 2]
    summary = t.run(t.host("192.168.42.40", MAC_A, "camera"), t.host("192.168.42.41", MAC_A, "tablet"),
                    t.host("192.168.42.42", MAC_A, "tablet"))
    assert len(t.devices()) == 2 and summary.new == [] and "kept apart" in str(summary.notices[0])


def test_two_routed_addresses_with_one_host_key_are_only_suggested(t):
    key = "ssh-ed25519 SHA256:same"
    t.run(t.host("192.168.42.50", ssh__hostkey=key), t.host("192.168.42.51", ssh__hostkey=key))
    assert len(t.devices()) == 2 and len(t.ws.inventory.suggestions()) == 1


def test_same_host_key_proves_one_machine_despite_different_names(t):
    key = "ssh-ed25519 SHA256:same"
    t.run(t.host("192.168.42.50", MAC_A, "www", ssh__hostkey=key), t.host("192.168.42.51", MAC_A, "mail",
                                                                          ssh__hostkey=key))
    assert len(t.only().ips) == 2


def test_distant_addresses_answered_at_the_first_hop_belong_to_the_gateway(t):
    gateway = {"ip": "192.168.42.1", "mac": "48:8F:5A:00:00:01", "name": "gw-office"}
    t.run(t.host(**gateway), t.host("10.9.0.1", name="gw-servers", gateway__address="192.168.42.1"),
          t.host("10.9.0.7", name="web"))
    router, web = sorted(t.devices(), key=lambda d: len(d.ips), reverse=True)
    assert router.ips == ["10.9.0.1", "192.168.42.1"] and web.ips == ["10.9.0.7"]
    # A later scan without this evidence still recognises the address.
    t.run(t.host(**gateway), t.host("10.9.0.1", name="gw-servers"))
    assert len(t.devices()) == 2


def test_a_distant_address_with_other_host_keys_is_not_the_gateway(t):
    t.run(t.host("192.168.42.1", "48:8F:5A:00:00:01", ssh__hostkey="ssh-rsa SHA256:a"),
          t.host("10.9.0.1", ssh__hostkey="ssh-rsa SHA256:b", gateway__address="192.168.42.1"))
    assert len(t.devices()) == 2


def test_proxy_arp_does_not_create_hundreds_of_devices(t):
    ghosts = [t.host(f"192.168.42.{i}", MAC_A, reason="arp-reply", latency=None) for i in range(10, 200)]
    summary = t.run(t.host("192.168.42.1", MAC_A), t.host("192.168.42.5", MAC_A, "pc", ssh__hostkey="k 1"), *ghosts)
    assert len(t.devices()) == 1 and "proxy ARP" in str(summary.notices[0])


def test_cloned_disks_are_not_merged(t):
    key = "ssh-ed25519 SHA256:cloned"
    t.run(t.host("192.168.42.60", MAC_A, "vm1", ssh__hostkey=key),
          t.host("192.168.42.61", MAC_B, "vm2", ssh__hostkey=key))
    assert len(t.devices()) == 2 and "SSH host key" in t.ws.inventory.suggestions()[0][2]


def test_card_address_learned_later_completes_the_same_device(t):
    t.run(t.host("192.168.42.10", None, "nas"))
    t.run(t.host("192.168.42.10", MAC_A, "nas"))
    assert (t.only().macs, len(t.only().addresses)) == ([MAC_A], 1)
    t.run(t.host("192.168.42.10", None, "nas"))   # A routed view loses the card, not the device.
    assert (t.only().macs, len(t.only().addresses)) == ([MAC_A], 1)


def test_routed_device_followed_by_its_name(t):
    t.run(t.host("192.168.42.10", None, "app.corp"))
    t.run(t.host("192.168.42.11", None, "app.corp"))
    assert t.only().ips == ["192.168.42.11"]
    t.run(t.host("192.168.42.11", None, "other.corp"))   # Another machine took the address.
    assert len(t.devices()) == 2


def test_generated_names_identify_nothing(t):
    t.run(t.host("192.168.42.10", None, "dhcp-192-168-42-10.lan"))
    t.run(t.host("192.168.42.11", None, "dhcp-192-168-42-10.lan"))
    assert len(t.devices()) == 2


def test_manual_merge_is_remembered(t):
    t.run(t.host("192.168.42.10", MAC_A, "server"), t.host("192.168.42.11", MAC_B))
    keep, other = t.ws.inventory.find("192.168.42.10"), t.ws.inventory.find("192.168.42.11")
    t.ws.inventory.set_manual(other.id, "location", "Rack 2")
    Correlator(t.ws).merge(keep.id, other.id)
    device = t.only()
    assert (device.id, len(device.macs), device.get("location")) == (keep.id, 2, "Rack 2")
    t.run(t.host("192.168.42.90", MAC_B))
    assert t.only().id == keep.id


def test_manual_split_is_remembered(t):
    observe = lambda: (t.host("192.168.42.10", MAC_A), t.host("192.168.42.11", MAC_A))  # noqa: E731
    t.run(*observe())
    device = t.only()
    fresh = Correlator(t.ws).split(device.id, "192.168.42.11")
    assert t.ws.inventory.device(fresh).ips == ["192.168.42.11"]
    assert t.ws.inventory.device(device.id).ips == ["192.168.42.10"]
    with pytest.raises(StorageError):
        Correlator(t.ws).split(device.id, "192.168.42.10")


# Presence

def test_presence_depends_on_coverage(t):
    t.run(t.host("192.168.42.10", MAC_A), t.host("192.168.42.11", MAC_B))
    silent = t.run(t.host("192.168.42.10", MAC_A), t.host("192.168.42.11", None, state="down",
                                                          reason="host-unreachable"))
    assert len(silent.missing) == 1
    assert t.ws.inventory.find("192.168.42.11").presence is Presence.UNREACHABLE
    t.run(t.host("192.168.42.10", MAC_A), probed=False)
    assert t.ws.inventory.find("192.168.42.11").presence is Presence.UNREACHABLE
    t.run(t.host("192.168.42.10", MAC_A))
    assert t.ws.inventory.find("192.168.42.11").presence is Presence.NOT_OBSERVED
    t.run(t.host("192.168.42.10", MAC_A), t.host("192.168.42.11", MAC_B))
    assert t.kinds() == ["device.returned"]


def test_cached_neighbours_are_not_presented_as_observed(t):
    t.run(t.host("192.168.42.10", MAC_A, state="unknown", reason="arp-cache-stale", latency=None), probed=False)
    assert t.only().presence is Presence.UNVERIFIED
    t.run(t.host("192.168.42.10", MAC_A))
    assert t.only().presence is Presence.OBSERVED


def test_a_decommissioned_device_seen_again_is_reported(t):
    t.run(t.host("192.168.42.10", MAC_A))
    t.ws.inventory.set_presence(t.only().id, Presence.DECOMMISSIONED)
    t.run()
    assert t.devices() == []
    t.run(t.host("192.168.42.10", MAC_A))
    change, = t.ws.inventory.changes(run_id=t.last)
    assert (change.kind, change.before) == ("device.returned", "decommissioned")


# Services

def test_service_history(t):
    t.run(t.host("192.168.42.10", MAC_A, services=[t.tcp(80, "http", "nginx", "1.24"), t.tcp(22, "ssh", "OpenSSH")],
                 tested="1-1024"))
    assert t.kinds() == ["device.new"]
    # A discovery without port scan proves nothing about the services.
    t.run(t.host("192.168.42.10", MAC_A))
    assert [s.key for s in t.only().open_services] == ["tcp/22", "tcp/80"]
    # A connect scan sees the port and does not erase the version.
    t.run(t.host("192.168.42.10", MAC_A, services=[t.tcp(80, "http", score=25)], tested="80"))
    assert t.only().service("tcp/80").software == "nginx 1.24" and t.kinds() == []
    t.run(t.host("192.168.42.10", MAC_A, services=[t.tcp(80, "http", "nginx", "1.27"), t.tcp(443, "https")],
                 tested="1-1024", rest="filtered"))
    assert t.kinds() == ["service.changed", "service.closed", "service.opened"]
    assert t.only().service("tcp/22").state is PortState.FILTERED


def test_closed_ports_do_not_fill_the_inventory(t):
    t.run(t.host("192.168.42.10", MAC_A, services=[t.tcp(81, state="closed"), t.tcp(82, state="filtered")]))
    assert t.only().services == []


def test_certificate_and_host_key_changes(t):
    def host(cert, key):
        return t.host("192.168.42.10", MAC_A, ssh__hostkey=f"ssh-ed25519 {key}",
                      services=[t.tcp(443, "https", tls={"certificate": {"sha256": cert, "subject": "CN=nas"}})])
    t.run(host("aa", "k1"))
    t.run(host("aa", "k1"))
    assert t.kinds() == []
    t.run(host("bb", "k2"))
    assert t.kinds() == ["certificate.changed", "hostkey.changed"]


# Evidence

def claim(value, source="dns", method="ptr", points=65, at="2026-06-01T00:00:00.000Z"):
    return Claim(value, source, method, points, at)


def test_agreement_reinforces_and_contradiction_is_shown():
    one = resolve("hostname", [claim("nas.lan")])
    two = resolve("hostname", [claim("nas.lan"), claim("NAS", "netbios", "node status", 75)])
    assert (one.level, two.level, two.value) == (Level.PROBABLE, Level.HIGH, "NAS")
    conflict = resolve("hostname", [claim("nas.lan"), claim("backup", "netbios", "node status", 70)])
    assert conflict.level is Level.CONFLICT and len(conflict.evidence) == 2


def test_agreement_never_becomes_a_confirmation():
    claims = [claim("Linux", f"s{i}", "m", 90) for i in range(8)]
    assert resolve("os", claims).level is Level.HIGH
    assert resolve("os", [claim("Linux 6.1", "snmp", "sysDescr", 100)]).level is Level.CONFIRMED


def test_same_source_twice_is_not_independent_evidence():
    twice = resolve("hostname", [claim("a", method="x", points=60), claim("a", method="y", points=60)])
    assert twice.score == 60


def test_old_claims_weigh_less():
    value = resolve("hostname", [claim("old", points=70, at="2024-01-01T00:00:00.000Z"),
                                 claim("new", "netbios", "node status", 65)])
    assert value.value == "new"


def test_precise_operating_system_is_preferred_when_compatible():
    value = resolve("os", [claim("Linux 5.0 - 5.14", "nmap", "os fingerprint", 80),
                           claim("Ubuntu 24.04", "banner", "ssh", 70)])
    assert (value.value, value.level) == ("Ubuntu 24.04", Level.HIGH)
    assert resolve("os", [claim("Windows 11", "a", "m", 80), claim("Linux", "b", "m", 78)]).level is Level.CONFLICT


@pytest.mark.parametrize(("text", "family", "short"), [
    ("Microsoft Windows Server 2022", "windows", "Windows Server"), ("Linux 4.15 - 5.19", "linux", "Linux"),
    ("Cisco IOS Software, C2960 Software", "cisco", "Cisco IOS"), ("VMware ESXi 8.0.2", "esxi", "VMware ESXi"),
    ("FreeBSD 14.0-RELEASE", "freebsd", "FreeBSD"), ("macOS 15.1", "darwin", "macOS"), ("something", "", "")])
def test_system_families(text, family, short):
    assert (osnames.family(text), osnames.short(text)) == (family, short)


@pytest.mark.parametrize(("name", "expected"), [
    ("dhcp-10-0-0-5.lan", True), ("ip-10-0-0-5.ec2.internal", True), ("host-12", True), ("nas", False),
    ("web01.corp", False), ("192-168-1-4", True), ("shipping-pc", False), ("localhost", True)])
def test_generated_names(name, expected):
    assert generic_name(name) is expected


def test_card_maker_is_not_device_maker(t):
    t.run(t.host("192.168.42.10", "00:1B:21:00:00:01"))
    device = t.only()
    assert "Intel" in device.get("nic_vendor") and device.get("vendor") == ""


# Classification

def kind(t, **options):
    services = options.pop("services", ())
    mac = options.pop("mac", None)
    claims = {k.replace("__", "."): [Claim(v, "test", "given", 90, t.now) for v in
                                     (values if isinstance(values, list) else [values])]
              for k, values in options.items()}
    if mac:
        from ruxnetmap.intel.correlate import mac_facts
        for fact in mac_facts(mac, t.now):
            claims.setdefault(fact.attribute, []).append(Claim.of(fact))
    return classify(claims, services, t.now)


def test_one_open_port_never_makes_a_type_probable(t):
    for port in (9100, 515, 554, 902, 8006, 502, 102):
        value = kind(t, services=[t.tcp(port, score=25)])
        assert value.level is Level.LOW, port
    assert kind(t, services=[t.tcp(80, "http", score=25)]) is None


def test_independent_evidence_accumulates(t):
    port = kind(t, services=[t.tcp(9100, score=25)])
    maker_and_port = kind(t, services=[t.tcp(9100, score=25)], mac="00:80:77:00:00:01")
    announced = kind(t, mdns__service=["_ipp._tcp", "_pdl-datastream._tcp"], mac="00:80:77:00:00:01")
    assert [v.value for v in (port, maker_and_port, announced)] == ["printer"] * 3
    assert port.score < maker_and_port.score < announced.score
    assert announced.level is Level.HIGH


@pytest.mark.parametrize(("facts", "expected"), [
    ({"mac": "00:11:32:00:00:01"}, "nas"),
    ({"mac": "00:09:BF:00:00:01"}, "game-console"),
    ({"mac": "00:50:56:00:00:01", "os": "Windows Server 2022"}, "virtual-machine"),
    ({"mac": "00:50:56:00:00:01", "os": "VMware ESXi 8.0"}, "hypervisor"),
    ({"role": "gateway"}, "router"),
    ({"role": "gateway", "os": "pfSense 2.7"}, "firewall"),
    ({"upnp__type": "urn:schemas-upnp-org:device:InternetGatewayDevice:1", "role": "gateway"}, "router"),
    ({"model": "iPhone15,2"}, "smartphone"),
    ({"model": "MacBookPro18,3"}, "laptop"),
    ({"snmp__capability": "bridge"}, "switch"),
    ({"lldp__capability": ["bridge", "wlan"]}, "access-point"),
    ({"hostname": "NPI1A2B3C"}, "printer"),
    ({"hostname": "ec2-1-2-3-4.compute-1.amazonaws.com"}, "cloud-instance"),
])
def test_type_rules(t, facts, expected):
    assert kind(t, **facts).value == expected


def test_a_mac_sharing_its_printer_is_not_a_printer(t):
    value = kind(t, mdns__service=["_ipp._tcp", "_smb._tcp"], os="macOS 15")
    assert value.value == "desktop"


def imported(kind):
    return {"imported.type": [Claim(kind, "import", "csv", 60, "2026-01-01T00:00:00Z", None)]}


def test_an_imported_type_is_only_probable():
    found = classify(imported("switch"), [], "")
    assert (found.value, found.level, found.method) == ("switch", Level.PROBABLE, "imported-type")


def test_an_observation_confirms_or_contradicts_an_imported_type():
    printing = {"mdns.service": [Claim("_ipp._tcp", "mdns", "announcement", 90, "2026-01-01T00:00:00Z", None)]}
    agreed = classify(imported("printer") | printing, [], "")
    assert agreed.value == "printer" and agreed.score > classify(printing, [], "").score
    disputed = classify(imported("switch") | printing, [], "")
    assert disputed.value == "printer" and {e["type"] for e in disputed.evidence} == {"printer", "switch"}


def test_conflicting_types_are_flagged(t):
    value = kind(t, model="DiskStation DS920+", mdns__service="_pdl-datastream._tcp")
    assert value.level is Level.CONFLICT and {e["type"] for e in value.evidence} == {"nas", "printer"}


def test_rules_are_documented_and_reachable():
    rules, caps = _default()
    assert len({r.id for r in rules}) == len(rules) and caps == {"port": 35}
    assert all(r.why and (r.weight or r.type == "*") for r in rules)
    covered = {r.type for r in rules}
    assert covered >= {t.value for t in DeviceType} - {"unknown"}


def test_manual_correction_stays_separate_from_observations(t):
    t.run(t.host("192.168.42.10", MAC_A))
    device = t.only()
    t.ws.inventory.set_manual(device.id, "type", "server")
    t.run(t.host("192.168.42.10", MAC_A))
    device = t.only()
    assert device.type is DeviceType.SERVER and device.values["type"].manual
    assert device.values["type"].evidence[0]["type"] == "nas"


def test_rebuild_gives_the_same_inventory(t):
    t.run(t.host("192.168.42.10", MAC_A, "nas", services=[t.tcp(80, "http", "nginx", "1.24")], tested="80"))
    t.run(t.host("192.168.42.20", MAC_A, "nas", services=[t.tcp(80, "http", "nginx", "1.27")], tested="80"))
    before, history = t.only(), len(t.ws.inventory.changes())
    assert Correlator(t.ws).rebuild() == 1
    after = t.only()
    assert (after.values, after.services, after.addresses) == (before.values, before.services, before.addresses)
    assert len(t.ws.inventory.changes()) == history


def test_makers():
    assert maker("00:80:77:00:00:01").type == "printer"
    assert maker("52:54:00:00:00:01").role == "virtual"
    assert maker(RANDOM) is None
