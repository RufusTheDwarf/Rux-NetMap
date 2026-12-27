"""Targets, authorised perimeter, consent and the last check before a packet leaves."""
import pytest

from fakes import ETH, IP, FakeNet
from ruxnetmap.core.errors import ConsentError, ScopeError, StopScan, TargetDenied
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.net.base import Interface, Route
from ruxnetmap.scope.plan import Consent, Guard, Options, Scope, ScopeEntry, make_plan
from ruxnetmap.scope.targets import AddressSet, parse_targets, resolve_names


def scope(*networks, **options):
    return Scope(tuple(ScopeEntry.parse(n, **options) for n in networks))


LAN = scope("192.168.42.0/24")


@pytest.mark.parametrize(("text", "count", "shown"), [
    ("192.168.1.0/24", 254, "192.168.1.0/24"),
    ("192.168.1.10", 1, "192.168.1.10"),
    ("192.168.1.10-20", 11, "192.168.1.10-192.168.1.20"),
    ("192.168.1.10-192.168.1.20", 11, "192.168.1.10-192.168.1.20"),
    ("10.0.0.0/31", 2, "10.0.0.0/31"),
    ("fd00::/126", 3, "fd00::1-fd00::3"),
    ("2001:db8::5", 1, "2001:db8::5"),
])
def test_targets_are_exact(text, count, shown):
    targets = parse_targets(text)
    assert targets.effective.count == count
    assert str(targets.effective) == shown


def test_lists_comments_exclusions_and_duplicates():
    targets = parse_targets("""
        192.168.1.0/29     # rack A
        192.168.1.3, 192.168.1.4; !192.168.1.6
        printer.lan  PRINTER.lan
    """, exclude="192.168.1.1")
    assert [str(ip) for ip in targets.effective] == ["192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5"]
    assert targets.names == ("printer.lan",)
    assert targets.duplicates == 3


@pytest.mark.parametrize("text", [
    "192.168.1.1/24", "999.1.1.1", "192.168.1.20-10", "224.0.0.1", "0.0.0.0", "255.255.255.255",
    "ff02::1", "fe80::1%eth0", "-oX", "$(reboot)", "a b/33", "192.168.1.0/33", "!printer.lan", "10.0.0.1-fd00::1",
])
def test_ambiguous_or_dangerous_targets_are_refused(text):
    with pytest.raises(ScopeError):
        parse_targets(text)


def test_host_bits_error_suggests_the_correction():
    with pytest.raises(ScopeError, match=r"192\.168\.1\.0/24"):
        parse_targets("192.168.1.77/24")


def test_address_sets_behave_like_sets():
    a, b = AddressSet.of("10.0.0.0/24"), AddressSet.of("10.0.0.128/25", "fd00::/120")
    assert (a - b).count == 128
    assert (a | b).count == 256 + 256
    assert (a & b) == AddressSet.of("10.0.0.128/25")
    assert IP("10.0.0.200") in a and IP("10.0.1.0") not in a and IP("fd00::1") not in a
    assert AddressSet.load(a.dump()) == a
    assert AddressSet.of("10.0.0.0/25", "10.0.0.128/25") == a


def test_huge_ipv6_blocks_are_accepted_but_never_enumerated():
    targets = parse_targets("fd00::/64")
    assert targets.effective.count == (1 << 64) - 1
    plan = make_plan(scope("fd00::/64"), targets, "quick", Options())
    assert plan.count == 0 and IP("fd00::7") in plan.targets
    with pytest.raises(ScopeError, match="limit"):
        make_plan(scope("10.0.0.0/8"), parse_targets("10.0.0.0/8"), "quick", Options())


def test_public_networks_need_an_explicit_acknowledgement():
    with pytest.raises(ScopeError, match="public"):
        ScopeEntry.parse("8.8.8.0/24")
    assert ScopeEntry.parse("8.8.8.0/24", public_ack=True).network.prefixlen == 24
    with pytest.raises(ScopeError, match=r"Did you mean 192\.168\.1\.0/24"):
        ScopeEntry.parse("192.168.1.5/24")
    with pytest.raises(ScopeError, match="VLAN"):
        ScopeEntry.parse("192.168.1.0/24", vlan=5000)


def test_a_plan_never_drops_a_foreign_target_silently():
    with pytest.raises(ScopeError, match=r"192\.168\.43\.1"):
        make_plan(LAN, parse_targets("192.168.42.1 192.168.43.1"), "quick", Options())
    limited = Scope((*LAN.entries, ScopeEntry.parse("192.168.42.128/25", excluded=True)))
    assert make_plan(limited, parse_targets("192.168.42.0/24"), "quick", Options()).count == 127
    with pytest.raises(ScopeError, match="excluded"):
        make_plan(limited, parse_targets("192.168.42.200"), "quick", Options())


def test_resolved_names_are_checked_against_the_scope():
    answers = {"nas.lan": [IP("192.168.42.9")], "evil.lan": [IP("192.168.42.5"), IP("8.8.8.8")], "gone.lan": []}
    accepted, mapping, refused = resolve_names(answers, answers.__getitem__, LAN.permits)
    assert [str(ip) for ip in accepted] == ["192.168.42.5", "192.168.42.9"]
    assert mapping == {"nas.lan": ["192.168.42.9"], "evil.lan": ["192.168.42.5"]}
    assert len(refused) == 2 and "8.8.8.8 is outside" in str(refused[0])


@pytest.mark.parametrize("change", [{"timeout_ms": 1}, {"workers": 0}, {"rate": 10**6}, {"max_seconds": 1},
                                    {"tcp_ports": (0,)}, {"tcp_ports": (70000,)}])
def test_option_limits(change):
    with pytest.raises(ScopeError):
        make_plan(LAN, parse_targets("192.168.42.2"), "quick", Options(**change))


def test_consent_is_explicit_single_use_and_follows_the_scope():
    plan = make_plan(LAN, parse_targets("192.168.42.2"), "quick", Options())
    with pytest.raises(ConsentError):
        Consent(plan, accepted=False)
    with pytest.raises(ConsentError):
        Consent(plan, accepted=1)  # Truthy is not an agreement.
    consent = Consent(plan, accepted=True)
    assert consent.claim(LAN) is plan
    with pytest.raises(ConsentError, match="already"):
        consent.claim(LAN)
    with pytest.raises(ScopeError, match="changed"):
        Consent(plan, accepted=True).claim(scope("10.0.0.0/24"))


def test_disruptive_methods_need_their_own_agreement():
    plan = make_plan(LAN, parse_targets("192.168.42.2"), "lab", Options(), disruptive=("fuzzing",))
    with pytest.raises(ConsentError, match="separate"):
        Consent(plan, accepted=True)
    assert Consent(plan, accepted=True, disruptive_accepted=True).claim(LAN) is plan


def guard(net, text="192.168.42.0/24", interface=ETH, perimeter=LAN):
    cancel = Cancel()
    plan = make_plan(perimeter, parse_targets(text), "quick", Options(), interface)
    return Guard(plan, net, cancel), cancel


def test_guard_accepts_the_plan_only():
    check, _ = guard(FakeNet(), "192.168.42.1-10")
    check.check(IP("192.168.42.2"))
    with pytest.raises(TargetDenied, match="outside"):
        check.check(IP("192.168.42.11"))


def test_guard_refuses_a_route_captured_by_a_vpn():
    net = FakeNet()
    from ipaddress import ip_network
    net.extra_routes = [Route(ip_network("192.168.42.64/26"), IP("192.168.42.1"), ETH.index)]
    check, _ = guard(net)
    check.check(IP("192.168.42.2"))
    with pytest.raises(TargetDenied, match="not directly reachable"):
        check.check(IP("192.168.42.70"))


def test_guard_accepts_the_second_interface_of_a_multihomed_host():
    """Two interfaces on one subnet: the system prefers the other one, the choice is still valid."""
    wifi = Interface(index=3, name="wifi", addresses=ETH.addresses, mac="00:50:56:00:00:21")
    net = FakeNet(wifi, ETH)
    assert net.route_to(IP("192.168.42.2")).interface == 3
    check, _ = guard(net, "192.168.42.2")
    check.check(IP("192.168.42.2"))


def test_guard_stops_when_the_interface_changes():
    net = FakeNet()
    check, cancel = guard(net)
    check.check(IP("192.168.42.2"))
    net.nics = ()
    check._checked = 0
    with pytest.raises(StopScan, match="changed"):
        check.check(IP("192.168.42.3"))
    assert cancel.failed


def test_guard_refuses_a_routed_target_without_route():
    lonely = Interface(index=7, name="eth", addresses=ETH.addresses)
    check, _ = guard(FakeNet(lonely), "10.9.0.5", lonely, scope("10.9.0.0/24"))
    with pytest.raises(TargetDenied, match="no route"):
        check.check(IP("10.9.0.5"))
