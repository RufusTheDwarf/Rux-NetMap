"""The catalogue of findings: what each one means and what to do about it.

A finding stores the identifier of its rule and the values that fill these texts, so the
same finding can be read in another language or after the wording was improved.
"""
from __future__ import annotations

from dataclasses import dataclass

from ruxnetmap.core.i18n import N_, Message, _
from ruxnetmap.core.model import Severity

CONFIGURATION, EXPOSURE, CHANGE, INVENTORY, VULNERABILITY = (
    "configuration", "exposure", "change", "inventory", "vulnerability")
KIND_LABELS = {CONFIGURATION: N_("Configuration"), EXPOSURE: N_("Exposure"), CHANGE: N_("Change"),
               INVENTORY: N_("Inventory"), VULNERABILITY: N_("Vulnerability")}


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    kind: str
    severity: Severity
    title: str
    meaning: str
    impact: str
    fix: str
    references: tuple[str, ...] = ()

    def text(self, part: str, params: dict) -> str:
        """`title`, `meaning`, `impact` or `fix` in the current language."""
        values = {"service": "", **params}
        if "type" in values:
            values["type"] = _common(_(values["type"]))
        return _(getattr(self, part), **values)


def _common(name: str) -> str:
    """The name of a type inside a sentence: "router", but "NAS" and "IoT device"."""
    first = name.partition(" ")[0]
    return name if first[1:] != first[1:].lower() else name[:1].lower() + name[1:]


C, H, M, L, I = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO  # noqa: E741

RULES: dict[str, Rule] = {r.id: r for r in (
    # Credentials and data without encryption
    Rule("cleartext-login", CONFIGURATION, H, N_("{protocol} carries credentials in clear"),
         N_("This protocol sends the user name, the password and the session without encryption."),
         N_("Anyone able to read the traffic between the client and the device obtains the credentials."),
         N_("Disable the service and use SSH or another encrypted protocol. If the device offers nothing else, "
            "restrict access to an administration segment."),
         ("https://www.rfc-editor.org/rfc/rfc4251",)),
    Rule("cleartext-possible", CONFIGURATION, M, N_("{protocol} can accept credentials in clear"),
         N_("The service answered without encryption. Whether it refuses a login before encryption starts was "
            "not tested."),
         N_("A client that is not configured for encryption sends its password in clear."),
         N_("Require encryption on the server, and disable the port without encryption where possible."),
         ("https://www.rfc-editor.org/rfc/rfc8314",)),
    Rule("http-login", CONFIGURATION, M, N_("A web page asks for a password without encryption"),
         N_("The server requests HTTP authentication on a connection that is not encrypted."),
         N_("The password can be read by anyone who can observe the traffic. With the Basic method it is only "
            "encoded."),
         N_("Serve this page over HTTPS only and redirect HTTP to it."),
         ("https://www.rfc-editor.org/rfc/rfc7617#section-4",)),
    Rule("http-admin", CONFIGURATION, L, N_("The web interface of this {type} is served without encryption"),
         N_("The page answered over HTTP and did not redirect to HTTPS."),
         N_("Credentials and settings typed in this interface travel in clear."),
         N_("Enable HTTPS in the settings of the device and disable or redirect HTTP."), ()),
    # TLS
    Rule("tls-expired", CONFIGURATION, M, N_("The certificate has expired"),
         N_("The certificate presented by the service was valid until {date}."),
         N_("Clients refuse the connection, or users learn to ignore security warnings."),
         N_("Renew the certificate and automate its renewal."), ("https://www.rfc-editor.org/rfc/rfc5280",)),
    Rule("tls-expiring", CONFIGURATION, L, N_("The certificate expires soon"),
         N_("The certificate presented by the service is valid until {date}."),
         N_("The service becomes unreachable for clients that verify certificates."),
         N_("Plan the renewal before this date."), ("https://www.rfc-editor.org/rfc/rfc5280",)),
    Rule("tls-future", CONFIGURATION, L, N_("The certificate is not valid yet"),
         N_("The certificate presented by the service starts on {date}."),
         N_("Clients refuse the connection until this date. The clock of the device can also be wrong."),
         N_("Check the clock of the device, then the certificate."), ("https://www.rfc-editor.org/rfc/rfc5280",)),
    Rule("tls-weak-key", CONFIGURATION, M, N_("The certificate uses a weak key"),
         N_("The key of the certificate is {key}. At least 2048 bits are expected for RSA, 256 for elliptic "
            "curves."),
         N_("The key can be recovered with enough computing power, which allows the server to be impersonated."),
         N_("Issue a new certificate with an ECDSA P-256 key or an RSA key of 3072 bits."),
         ("https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",)),
    Rule("tls-weak-signature", CONFIGURATION, M, N_("The certificate is signed with an obsolete algorithm"),
         N_("The signature uses {algorithm}, for which collisions can be produced."),
         N_("Current clients refuse it, and a forged certificate is conceivable."),
         N_("Issue a new certificate signed with SHA-256 or better."),
         ("https://www.rfc-editor.org/rfc/rfc9325#section-4.5",)),
    Rule("tls-old-version", CONFIGURATION, M, N_("Obsolete versions of TLS are accepted"),
         N_("The service accepted {versions}. These versions were withdrawn by the IETF."),
         N_("An attacker placed on the path can exploit known weaknesses of these versions."),
         N_("Accept TLS 1.2 and TLS 1.3 only."),
         ("https://www.rfc-editor.org/rfc/rfc8996", "https://www.rfc-editor.org/rfc/rfc7568")),
    Rule("tls-weak-cipher", CONFIGURATION, M, N_("Weak cipher suites are accepted"),
         N_("The service accepts suites without authentication, without encryption or with an obsolete cipher."),
         N_("The confidentiality of these connections is not guaranteed."),
         N_("Restrict the suites to those with AES-GCM or ChaCha20 and an ephemeral key exchange."),
         ("https://www.rfc-editor.org/rfc/rfc9325",)),
    Rule("tls-untrusted", CONFIGURATION, I, N_("The certificate is not trusted by this computer"),
         N_("Reason given by the certificate store: {reason}. This is common for the interface of an "
            "appliance."),
         N_("A user cannot distinguish the real server from an imitation."),
         N_("Install a certificate issued by an authority your computers trust, or distribute the authority "
            "of the device."), ()),
    Rule("tls-name", CONFIGURATION, L, N_("The certificate does not match the name of the device"),
         N_("The device is known as {name}. The certificate covers {names}."),
         N_("Clients that connect by name show a warning."),
         N_("Issue a certificate that contains the names used by the clients."),
         ("https://www.rfc-editor.org/rfc/rfc9525",)),
    # SSH, SMB, RDP, VNC
    Rule("ssh-v1", CONFIGURATION, H, N_("SSH version 1 is accepted"),
         N_("The server announces a protocol version compatible with SSH 1."),
         N_("Version 1 has design flaws that allow a session to be modified or decrypted."),
         N_("Allow version 2 only, or replace the device if it cannot."),
         ("https://www.rfc-editor.org/rfc/rfc4253",)),
    Rule("ssh-weak", CONFIGURATION, L, N_("SSH offers obsolete algorithms"),
         N_("The server still offers: {algorithms}."),
         N_("A client that prefers one of them gets weaker protection."),
         N_("Remove these algorithms from the configuration of the server, after checking the oldest clients."),
         ("https://www.rfc-editor.org/rfc/rfc9142", "https://www.rfc-editor.org/rfc/rfc8758")),
    Rule("smb1", CONFIGURATION, H, N_("SMB version 1 is enabled"),
         N_("The device accepted a negotiation with SMB 1, deprecated by Microsoft since 2014."),
         N_("This version has no protection against tampering and was used by worms such as WannaCry."),
         N_("Disable SMB 1. Check first whether an old printer or scanner still depends on it."),
         ("https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-"
          "smbv1-v2-v3",)),
    Rule("smb-signing", CONFIGURATION, M, N_("SMB signing is not required"),
         N_("The server reports: {state}."),
         N_("An attacker on the local network can relay an authentication to this server."),
         N_("Require signing on servers and clients."),
         ("https://learn.microsoft.com/windows-server/storage/file-server/smb-signing-overview",)),
    Rule("rdp-nla", CONFIGURATION, M, N_("Remote Desktop accepts sessions without network level authentication"),
         N_("The server accepted these security layers: {layers}."),
         N_("The login screen is reachable before authentication, which exposes more code and allows weaker "
            "encryption."),
         N_("Require network level authentication."),
         ("https://learn.microsoft.com/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-"
          "allow-access",)),
    Rule("vnc-open", CONFIGURATION, C, N_("VNC accepts connections without a password"),
         N_("The server offers the security type None."),
         N_("Anyone who reaches this port sees and controls the screen."),
         N_("Set a password at once, then restrict access or use a tunnel."),
         ("https://www.rfc-editor.org/rfc/rfc6143#section-7.2.1",)),
    # Access
    Rule("open-access", CONFIGURATION, C, N_("{protocol} answers without authentication"),
         N_("A read-only request was accepted without credentials."),
         N_("Anyone who reaches this port can read the data, and usually modify it."),
         N_("Enable authentication and listen only on the addresses that need the service."), ()),
    Rule("ftp-anonymous", CONFIGURATION, M, N_("FTP accepts anonymous sessions"),
         N_("The server accepted the user name anonymous."),
         N_("The published files are readable by everyone, and sometimes writable."),
         N_("Disable anonymous access or check that only public files are there."),
         ("https://www.rfc-editor.org/rfc/rfc1635",)),
    Rule("dns-open", EXPOSURE, M, N_("This DNS server resolves names for anyone"),
         N_("It accepted a recursive query on a public address."),
         N_("It can be used to amplify attacks against third parties."),
         N_("Allow recursion only for your own networks."), ("https://www.rfc-editor.org/rfc/rfc5358",)),
    Rule("control-interface", EXPOSURE, H, N_("The {protocol} interface can be reached"),
         N_("This interface controls the machine or the platform behind it. No request was sent beyond its "
            "identification."),
         N_("Whoever is accepted by this interface controls the system."),
         N_("Bind it to the local machine or to an administration segment, and require client certificates."),
         ()),
    Rule("database-routed", EXPOSURE, M, N_("The {protocol} database can be reached from another segment"),
         N_("The connection was accepted from {vantage}, outside the subnet of the server."),
         N_("Every device of this other segment can try to authenticate."),
         N_("Allow the application servers only. Declare a policy if this access is expected."), ()),
    Rule("industrial", EXPOSURE, H, N_("The {protocol} controller can be reached"),
         N_("This industrial protocol has no authentication. The port accepted a connection from {vantage}."),
         N_("Any device able to reach it can read and often write process values."),
         N_("Isolate the controllers in their own segment and filter this port."),
         ("https://csrc.nist.gov/pubs/sp/800/82/r3/final",)),
    Rule("legacy-service", CONFIGURATION, M, N_("An obsolete service is active: {protocol}"),
         N_("This service has no useful role on a current network."),
         N_("It reveals information or can be abused, without any benefit."),
         N_("Disable it."), ()),
    Rule("upnp-gateway", CONFIGURATION, L, N_("The router accepts port openings through UPnP"),
         N_("It announces an Internet Gateway Device service."),
         N_("Any program on the network can publish a port on the Internet without asking."),
         N_("Disable UPnP on the router, or limit it to the devices that need it."),
         ("https://openconnectivity.org/developer/specifications/upnp-resources/upnp/",)),
    Rule("netbios", CONFIGURATION, L, N_("NetBIOS name service is active"),
         N_("The device answered a NetBIOS name request."),
         N_("Names resolved this way can be forged by any device of the local network."),
         N_("Disable NetBIOS over TCP/IP when no old application needs it."),
         ("https://www.rfc-editor.org/rfc/rfc1002",)),
    # Software
    Rule("end-of-support", CONFIGURATION, H, N_("{product} no longer receives security updates"),
         N_("The publisher ended support on {date}."),
         N_("New vulnerabilities stay without correction."),
         N_("Plan an upgrade to a supported version."), ()),
    Rule("support-ending", CONFIGURATION, L, N_("Support for {product} ends soon"),
         N_("The publisher ends support on {date}."),
         N_("After this date, new vulnerabilities stay without correction."),
         N_("Plan an upgrade to a supported version."), ()),
    # Network
    Rule("duplicate-ip", CONFIGURATION, H, N_("Two devices use the address {ip}"),
         N_("Several network cards answered for the same address: {macs}."),
         N_("Traffic reaches one or the other in turn. Connections fail without an obvious reason."),
         N_("Find both devices, then give one of them another address. Check the fixed addresses inside the DHCP "
            "range."),
         ("https://www.rfc-editor.org/rfc/rfc5227",)),
    Rule("dns-mismatch", CONFIGURATION, L, N_("The DNS records of this device disagree"),
         N_("The address points to {name}, and this name does not point back to the address."),
         N_("Logs, certificates and some services rely on both directions."),
         N_("Correct the A, AAAA or PTR record. A DHCP server that updates DNS can also leave old records."),
         ("https://www.rfc-editor.org/rfc/rfc1912#section-2.1",)),
    Rule("several-dhcp", CONFIGURATION, M, N_("Several DHCP servers answer on this segment"),
         N_("Offers were received from: {servers}. This is normal with a redundant pair."),
         N_("An unplanned server gives wrong addresses, gateways or DNS servers."),
         N_("Check that each of them is yours. If one is not, find its port on the switch from its MAC address."),
         ("https://www.rfc-editor.org/rfc/rfc2131",)),
    # Inventory and changes
    Rule("unapproved", INVENTORY, L, N_("This device was never reviewed"),
         N_("Other devices of this workspace are approved, this one is not. It was first seen on {date}."),
         N_("An unknown device can be a forgotten machine or an unauthorized one."),
         N_("Identify it, then approve it or remove it from the network."), ()),
    Rule("hostkey-changed", CHANGE, M, N_("The SSH host key changed"),
         N_("The {kind} key went from {old} to {new}."),
         N_("The machine was reinstalled or replaced, or another machine answers in its place."),
         N_("Compare the new fingerprint on the console of the device before you accept it."),
         ("https://www.rfc-editor.org/rfc/rfc4251#section-4.1",)),
    Rule("service-appeared", CHANGE, L, N_("A new service opened on an approved device"),
         N_("{service} was not open when this device was approved."),
         N_("A program was installed or a setting changed."),
         N_("Check that this change is expected, then approve the device again."), ()),
    # Policies
    Rule("policy-access", EXPOSURE, M, N_("{policy}: access from an unexpected segment"),
         N_("The policy accepts connections from {allowed} only. {service} accepted one from {vantage}."),
         N_("The segmentation you declared is not effective for this service."),
         N_("Correct the filtering, or the policy if this access is expected."), ()),
    Rule("policy-port", EXPOSURE, M, N_("{policy}: unexpected open port"),
         N_("The policy accepts {allowed} on these devices. {service} is open."),
         N_("A service was enabled without being declared."),
         N_("Disable the service, or add it to the policy."), ()),
    Rule("policy-forbidden", EXPOSURE, M, N_("{policy}: forbidden service"),
         N_("The policy excludes this service on these devices. {service} is open."),
         N_("The rule you declared is not applied on this device."),
         N_("Disable the service, or correct the policy."), ()),
    Rule("policy-segment", EXPOSURE, M, N_("{policy}: device outside its segment"),
         N_("The policy expects these devices in {allowed}. This one uses {ip}."),
         N_("The device escapes the filtering planned for its category."),
         N_("Move it to the right segment, or correct the policy."), ()),
    Rule("policy-version", CONFIGURATION, M, N_("{policy}: version below the expected one"),
         N_("The policy requires {product} {minimum} or later. The service announces {version}."),
         N_("The device did not receive the expected update."),
         N_("Update it. A distribution can correct a flaw without changing the announced version."), ()),
    # Known vulnerabilities
    Rule("cve", VULNERABILITY, M, N_("{cve} potentially affects {product}"),
         N_("{description}"),
         N_("The match relies on the version announced on the network. The flaw itself was not tested."),
         N_("Compare the installed version with the advisory of its publisher, then update it if needed."), ()),
    Rule("cve-packaged", VULNERABILITY, I, N_("The version of {product} does not tell whether it is corrected"),
         N_("{count} published vulnerabilities name this upstream version, but {distribution} corrects its "
            "packages without changing the announced version."),
         N_("Nothing can be concluded from the network, in one direction or the other."),
         N_("On the device, check that the security updates of {distribution} are installed and that the service "
            "was restarted since."), ()),
)}


def message(finding, part: str = "title") -> str:
    """Text of a finding in the current language."""
    rule = RULES.get(finding.rule)
    return rule.text(part, finding.params) if rule else finding.rule


def evidence(finding) -> list[str]:
    return [str(Message.load(item)) for item in finding.evidence]
