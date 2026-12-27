"""Families of operating systems, so that "Ubuntu" and "Linux 5.x" are not a contradiction."""
from __future__ import annotations

import re

# pattern, family used to compare claims, short name
_KNOWN: tuple[tuple[re.Pattern[str], str, str], ...] = tuple(
    (re.compile(pattern, re.I), family, name) for pattern, family, name in (
        (r"\bdiskstation|\bdsm\b|synology", "linux", "Synology DSM"),
        (r"\bqts\b|quts|qnap", "linux", "QNAP QTS"),
        (r"truenas scale", "linux", "TrueNAS SCALE"),
        (r"truenas|freenas", "freebsd", "TrueNAS"),
        (r"pfsense", "freebsd", "pfSense"),
        (r"opnsense", "freebsd", "OPNsense"),
        (r"openwrt|\blede\b", "linux", "OpenWrt"),
        (r"dd-wrt", "linux", "DD-WRT"),
        (r"routeros|mikrotik", "linux", "MikroTik RouterOS"),
        (r"unifi|edgeos|airos", "linux", "Ubiquiti"),
        (r"esxi?\b|vmware esx", "esxi", "VMware ESXi"),
        (r"proxmox", "linux", "Proxmox VE"),
        (r"xenserver|xcp-ng", "linux", "XenServer / XCP-ng"),
        (r"ios[ -]?xe|cisco ios xe", "cisco", "Cisco IOS XE"),
        (r"nx-?os", "cisco", "Cisco NX-OS"),
        (r"cisco adaptive|\basa\b", "cisco", "Cisco ASA"),
        (r"cisco (ios|internetwork)", "cisco", "Cisco IOS"),
        (r"junos|juniper", "freebsd", "Junos"),
        (r"fortios|fortigate|fortinet", "linux", "FortiOS"),
        (r"pan-?os|palo alto", "linux", "PAN-OS"),
        (r"arubaos|procurve|comware", "network", "HPE Aruba"),
        (r"android", "linux", "Android"),
        (r"chrome ?os", "linux", "ChromeOS"),
        (r"\btvos\b|apple tv", "darwin", "tvOS"),
        (r"\bipados\b|\bipad", "darwin", "iPadOS"),
        (r"\biphone|\bios \d|apple ios", "darwin", "iOS"),
        (r"mac ?os|os x|darwin", "darwin", "macOS"),
        (r"windows server|win(dows)? ?(2000|2003|2008|2012|2016|2019|2022|2025)", "windows", "Windows Server"),
        (r"windows|microsoft-ds|win32|win64", "windows", "Windows"),
        (r"ubuntu", "linux", "Ubuntu"),
        (r"raspbian|raspberry pi os", "linux", "Raspberry Pi OS"),
        (r"debian", "linux", "Debian"),
        (r"red hat|rhel|\bel[789]\b", "linux", "Red Hat Enterprise Linux"),
        (r"rocky", "linux", "Rocky Linux"),
        (r"almalinux", "linux", "AlmaLinux"),
        (r"centos", "linux", "CentOS"),
        (r"fedora", "linux", "Fedora"),
        (r"suse", "linux", "SUSE Linux"),
        (r"alpine", "linux", "Alpine Linux"),
        (r"arch linux", "linux", "Arch Linux"),
        (r"amazon linux", "linux", "Amazon Linux"),
        (r"freebsd", "freebsd", "FreeBSD"),
        (r"openbsd", "openbsd", "OpenBSD"),
        (r"netbsd", "netbsd", "NetBSD"),
        (r"solaris|sunos|illumos|omnios", "solaris", "Solaris"),
        (r"\baix\b", "aix", "AIX"),
        (r"hp-?ux", "hpux", "HP-UX"),
        (r"vxworks", "vxworks", "VxWorks"),
        (r"\blwip\b", "embedded", "lwIP"),
        (r"free ?rtos", "embedded", "FreeRTOS"),
        (r"linux", "linux", "Linux"),
        (r"\bunix\b", "unix", "Unix"),
    ))

# Families one claim can name while another one names a member of it.
_PARENTS = {"unix": {"linux", "freebsd", "openbsd", "netbsd", "darwin", "solaris", "aix", "hpux"},
            "embedded": {"linux", "vxworks"}, "network": {"linux", "cisco", "freebsd"}}


def family(text: str) -> str:
    return next((f for pattern, f, _ in _KNOWN if pattern.search(text)), "")


def short(text: str) -> str:
    return next((name for pattern, _, name in _KNOWN if pattern.search(text)), "")


def compatible(a: str, b: str) -> bool:
    """Whether two descriptions can both be true for one system."""
    fa, fb = family(a), family(b)
    return not fa or not fb or fa == fb or fb in _PARENTS.get(fa, ()) or fa in _PARENTS.get(fb, ())


def specificity(text: str) -> int:
    """Generic kernel names lose against a distribution or a product version."""
    name = short(text)
    generic = name in ("Linux", "Unix", "Windows", "lwIP", "")
    return (0 if generic else 2) + bool(re.search(r"\d", text))


# A distribution keeps one version of OpenSSH for the whole life of a release.
_RELEASES = {"Ubuntu": {"6.6.1p1": "14.04", "7.2p2": "16.04", "7.6p1": "18.04", "8.2p1": "20.04", "8.9p1": "22.04",
                        "9.6p1": "24.04"},
             "Debian": {"7.4p1": "9", "7.9p1": "10", "8.4p1": "11", "9.2p1": "12"}}
_BANNERS = tuple((re.compile(pattern, re.I), name) for pattern, name in (
    (r"raspbian", "Raspberry Pi OS"), (r"ubuntu", "Ubuntu"), (r"debian|deb\d+u", "Debian"),
    (r"freebsd", "FreeBSD"), (r"windows", "Windows"), (r"cisco", "Cisco IOS"), (r"rosssh", "MikroTik RouterOS")))


def from_ssh(banner: str) -> str:
    """System named by an SSH banner, with its release when the package revision tells it."""
    name = next((n for pattern, n in _BANNERS if pattern.search(banner)), "")
    if name in ("Debian", "Raspberry Pi OS") and (revision := re.search(r"deb(\d+)u", banner)):
        return f"{name} {revision[1]}"
    version = re.search(r"OpenSSH_(\d+(?:\.\d+)+p\d+)", banner)
    release = _RELEASES.get(name, {}).get(version[1]) if version else None
    return f"{name} {release}" if release else name
