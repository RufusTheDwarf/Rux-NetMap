"""The seven scan profiles: what each one does, needs, sends and cannot tell."""
from __future__ import annotations

from dataclasses import dataclass, field, replace

from ruxnetmap.core.errors import ScopeError
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.ports import format_ports, parse_ports
from ruxnetmap.discovery.services import NATIVE_PORTS
from ruxnetmap.scanners import scripts
from ruxnetmap.scanners.nmap import DOWNLOAD, NmapInfo, NmapJob, catalogue, top_ports
from ruxnetmap.scope.plan import Options, ScanPlan

# Services that only exist over UDP and matter for an inventory or an audit.
UDP_PORTS = "53,67,69,111,123,137,161,500,623,1900,5353"
HIGH_RATE = 1000


@dataclass(frozen=True, slots=True)
class Profile:
    """Texts shown before the confirmation. They describe the code below and nothing else."""
    id: str
    name: str
    purpose: str
    tools: str
    permissions: str
    traffic: str
    limits: str
    risks: str

    @property
    def passive(self) -> bool:
        return self.id == "passive"


PROFILES = {p.id: p for p in (
    Profile(
        "passive", N_("Passive Inventory"),
        N_("Reads what this computer already knows: neighbour tables, routes and local name cache."),
        N_("Operating system tables."),
        N_("None."),
        N_("No packet is sent."),
        N_("Only shows devices that recently exchanged traffic with this computer on the local link. "
           "Old entries can describe a device that left."),
        N_("None for the network.")),
    Profile(
        "quick", N_("Quick Discovery"),
        N_("Finds the devices that answer, with their names and announced services."),
        N_("ICMP, ARP or neighbour discovery, TCP connection on five usual ports and route observation for "
           "routed targets, DNS, mDNS, SSDP and NetBIOS."),
        N_("None. On Linux, raw ARP needs the CAP_NET_RAW capability. Without it, the system resolves addresses."),
        N_("Two to seven small packets per address, limited by the chosen rate."),
        N_("A firewall can hide a device located behind a router. No port inventory."),
        N_("Negligible. An intrusion detection system can report the sweep.")),
    Profile(
        "standard", N_("Standard Inventory"),
        N_("Quick discovery, then the most common TCP ports of each device found and what their services "
           "announce."),
        N_("Quick discovery and Nmap on the 200 most common ports. Without Nmap, Rux-NetMap tests its own list. "
           "SNMP reads the equipment whose access you declared."),
        N_("None. With raw packets, Nmap also reports the reason of each state."),
        N_("About 200 packets per device found."),
        N_("Services on unusual ports are not seen. Service names come from the port number unless the service "
           "announces itself."),
        N_("Low.")),
    Profile(
        "services", N_("Service Identification"),
        N_("Identifies products, versions, certificates and host keys on 1000 TCP ports."),
        N_("Nmap with version detection and seven reviewed scripts, native TLS and HTTP reading, SNMP on the "
           "equipment whose access you declared."),
        N_("None."),
        N_("Several thousand packets per device with open services."),
        N_("A version comes from what the service declares. Distributions often fix vulnerabilities without "
           "changing it."),
        N_("Moderate. Probes sent to unknown services can disturb fragile or industrial equipment.")),
    Profile(
        "os", N_("OS Identification"),
        N_("Adds the comparison of network behaviour with the signatures of Nmap."),
        N_("Service Identification and Nmap system detection."),
        N_("Raw packets: administrator rights or CAP_NET_RAW on Linux, Npcap on Windows."),
        N_("Service Identification, plus about 30 crafted packets per device."),
        N_("Needs one open and one closed port. The result is a similarity, never a proof."),
        N_("Moderate. Unusual packets can disturb very old or industrial equipment.")),
    Profile(
        "audit", N_("Defensive Configuration Audit"),
        N_("Reads the security settings of the services found: TLS, SSH, SMB, RDP, DNS and mail."),
        N_("Service Identification, the reviewed scripts and eleven UDP ports."),
        N_("None. UDP tests need raw packets and are skipped without them."),
        N_("Several thousand packets per device, with complete sessions up to authentication."),
        N_("Reads configurations and never tests a vulnerability. No password is guessed: the only accounts "
           "presented are the SNMP accesses that you declared."),
        N_("Moderate. The connections appear in the logs of the services.")),
    Profile(
        "lab", N_("Authorized Lab Diagnostics"),
        N_("Runs the ports, protocols and scripts you choose on equipment you control."),
        N_("Nmap with chosen options, native route observation, SNMP on the equipment whose access you "
           "declared."),
        N_("Depends on the options. UDP and system detection need raw packets."),
        N_("Depends on the options. All ports on one device represent at least 65 535 packets."),
        N_("Only reviewed scripts are accepted."),
        N_("High with sensitive options, which need a separate confirmation.")),
)}


@dataclass(frozen=True, slots=True)
class Custom:
    """Choices of the operator for the lab profile."""
    tcp: str = "top:1000"
    udp: str = ""
    versions: bool = True
    os: bool = False
    scripts: tuple[str, ...] = ()
    traceroute: bool = True


@dataclass(frozen=True, slots=True)
class Recipe:
    """What a profile becomes on this computer, with the reasons of every difference."""
    profile: Profile
    options: Options
    nmap: NmapJob | None = None
    disruptive: tuple[Message, ...] = ()
    notices: tuple[Message, ...] = field(default=())


def recipe(profile_id: str, nmap: NmapInfo | None, *, base: Options | None = None, custom: Custom | None = None,
           elevated: bool = False) -> Recipe:
    profile = PROFILES.get(profile_id)
    if profile is None:
        raise ScopeError("{name} is not a scan profile.", name=profile_id)
    options = base or Options()
    if profile.passive:
        return Recipe(profile, replace(options, icmp=False, arp=False, tcp_ping=False, dns=False, mdns=False,
                                       ssdp=False, netbios=False, identify=False, tls=False, tcp_ports=(),
                                       upnp_description=False, snmp=False, traceroute=False))
    if profile.id == "quick":
        options = replace(options, snmp=False)
        return Recipe(profile, options, disruptive=tuple(_disruptive(None, options)))
    # make_plan() only keeps SNMP when an access of the workspace concerns the plan.
    options = replace(options, identify=True, upnp_description=True, tls=True, snmp=True,
                      traceroute=(custom or Custom()).traceroute if profile.id == "lab" else options.traceroute)
    notices: list[Message] = []
    if nmap is None or not nmap.usable:
        ports = tuple(options.tcp_ports) or NATIVE_PORTS
        if custom and custom.tcp and not custom.tcp.startswith("top:"):
            ports = parse_ports(custom.tcp)
        if nmap is None:
            notices.append(Message.of(
                "Nmap is not installed. Rux-NetMap tests {count} TCP ports itself, without version detection. "
                "Nmap is available from {url}.", count=len(ports), url=DOWNLOAD))
        else:
            notices.append(Message.of("Nmap cannot be used: {problem}", problem=nmap.problem))
        return Recipe(profile, replace(options, tcp_ports=ports), disruptive=tuple(_disruptive(None, options)),
                      notices=tuple(notices))

    raw = nmap.raw or (elevated and nmap.elevate is not None)
    job = _job(profile.id, custom or Custom())
    if profile.id != "lab" and (common := top_ports(nmap, int(job.tcp.removeprefix("top:")))):
        # Databases, containers and industrial services are often missing from the common ports.
        job = replace(job, tcp=format_ports({*common, *NATIVE_PORTS}))
    if (job.udp or job.os) and not raw:
        if job.udp:
            notices.append(Message.of("UDP ports are not tested: raw packets are not available."))
        if job.os:
            notices.append(Message.of("System detection is skipped: raw packets are not available."))
        job = replace(job, udp="", os=False)
    job = replace(job, raw=nmap.raw, elevated=elevated and not nmap.raw and nmap.elevate is not None)
    if job.scripts:
        accepted, refused = scripts.verify(job.scripts, catalogue(nmap))
        notices += refused
        job = replace(job, scripts=tuple(accepted))
    return Recipe(profile, options, job.validated(), tuple(_disruptive(job, options)), tuple(notices))


def _job(profile_id: str, custom: Custom) -> NmapJob:
    if profile_id == "standard":
        return NmapJob(tcp="top:200")
    if profile_id == "services":
        return NmapJob(tcp="top:1000", versions=True, scripts=scripts.IDENTIFY)
    if profile_id == "os":
        return NmapJob(tcp="top:1000", versions=True, os=True, scripts=scripts.IDENTIFY)
    if profile_id == "audit":
        return NmapJob(tcp="top:1000", udp=UDP_PORTS, versions=True, scripts=scripts.AUDIT, host_minutes=30)
    return NmapJob(tcp=custom.tcp, udp=custom.udp, versions=custom.versions, os=custom.os, scripts=custom.scripts,
                   host_minutes=60)


def _disruptive(job: NmapJob | None, options: Options) -> list[Message]:
    found = list(job.sensitive) if job is not None else []
    if options.rate > HIGH_RATE:
        found.append(Message.of("{rate} packets per second can saturate small equipment.", rate=options.rate))
    return found


def seconds_for_discovery(plan: ScanPlan) -> float:
    """Upper estimate of the discovery phase. The rest depends on what is found."""
    options = plan.options
    probes = options.icmp + options.arp
    if not probes:
        return 0.0
    paced = plan.count * probes / options.rate
    waited = plan.count * probes * options.timeout_ms / 1000 / options.workers
    return max(paced, waited)
