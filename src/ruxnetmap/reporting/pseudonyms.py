"""Pseudonyms for the values that identify somebody, and the texts rewritten with them.

One original value always gives the same pseudonym in a report. A text is read once, from left to
right, so that what was replaced is never read again. An ordinary word stays only when nothing says
that it belongs to this site: a sentence that says less is better than the name of a customer.
"""
from __future__ import annotations

import json
import re
import tomllib
import unicodedata
from collections.abc import Iterable, Iterator
from functools import cache, lru_cache
from importlib import resources
from ipaddress import ip_address, ip_interface
from itertools import count, groupby

from ruxnetmap import config
from ruxnetmap.audit.rules import RULES
from ruxnetmap.core import words
from ruxnetmap.core.inventory import DeviceType
from ruxnetmap.core.mac import is_local, parse_mac
from ruxnetmap.diagnostics.assistant import PROBES
from ruxnetmap.discovery.services import usual_name
from ruxnetmap.intel import osnames
from ruxnetmap.reporting.renumber import Plan, constant
from ruxnetmap.reporting.terms import GLOSSARY
from ruxnetmap.scanners.scripts import FORBIDDEN, REVIEWED, SENSITIVE

# Hosts that this program names itself: documentation, public data, the pages that test an access, and
# the domains that end the names of SSH algorithms.
PUBLIC = frozenset({p.host for p in PROBES.values()} | {
    "nmap.org", "endoflife.date", "nvd.nist.gov", "www.rfc-editor.org", "learn.microsoft.com", "csrc.nist.gov",
    "openssh.com", "libssh.org", "ssh.com", "lysator.liu.se", "localhost"})
# Parts of a domain, or of the name of a workspace, that thousands of sites share.
_SHARED = frozenset({
    "com", "net", "org", "gov", "edu", "arpa", "in-addr", "home", "lan", "local", "localdomain", "internal",
    "intranet", "corp", "private", "fritz", "box", "example", "test", "workgroup", "mshome", "office", "main",
    "head", "site", "branch", "lab", "demo", "customer", "client", "company", "house", "building", "floor",
    "room", "rack", "www", "mail", "vpn", "wifi", "audit"})
# Kinds of names that people also glue to other letters, as in "jpmueller".
_ROOTS = frozenset({"site", "domain", "person", "organisation"})
_ROOT = 6              # letters of the shortest name that is looked for at the beginning and at the end of a word

_MAC = (r"(?<![\w:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-])|"
        r"(?<![\w.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![\w.])")
_IP = (r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[\w.-]+)?(?:/\d{1,3})?(?![\w:])|"
       r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?!\.?\d|\w)")
PLACE = re.compile(f"(?P<mac>{_MAC})|(?P<ip>{_IP})")
ZONE = re.compile(r"%[\w.-]+")
# A path goes on until a character that ends a value: its folders can contain spaces, as in "OneDrive - Company".
_FILE = (r"(?:(?<!\w)[A-Za-z]:[\\/]|\\\\(?=\w))[^:*?\"<>|,;()\n]*|"
         r"(?<![\w/:.*<])~?/(?!\d{1,3}\b)(?=[\w.])[^\"':;,()\n]*")
_PATH = re.compile(r"[A-Za-z]:[\\/]|\\\\|~?/")
# A GUID, the identifier of a Windows account, or a long number without separators, such as a hardware address.
_IDENTIFIER = (r"\b[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\b|\bS-1-\d+(?:-\d+){2,}\b|"
               r"(?<![\w.-])(?=[A-Fa-f]*\d)[0-9A-Fa-f]{12,}(?![\w.-])")
_TOKEN = re.compile("|".join((
    r"(?P<quoted>(?<!\w)'[^'\n]{1,300}'(?!\w)|\"[^\"\n]{1,300}\")",
    r"(?P<url>\b[A-Za-z][A-Za-z0-9+.-]{1,9}://(?P<site>\[[^\]\s]+\]|[^\s/:\"'<>]+)(?P<port>:\d+)?"
    r"(?P<page>/[^\s\"'<>]*)?)",
    r"(?P<mail>[\w.+-]+@[\w-]+(?:\.[\w-]+)+)",
    f"(?P<file>{_FILE})", f"(?P<identifier>{_IDENTIFIER})", f"(?P<mac>{_MAC})", f"(?P<ip>{_IP})",
    r"(?P<host>(?<![\w.@-])(?:[A-Za-z0-9_](?:[\w-]*\w)?\.)+[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9](?![\w-]))",
    r"(?P<word>\w(?:[\w.-]*\w)?)")))
_PIECES = re.compile(r"[^\W_]+|[\W_]+")
_HOST = re.compile(r"(?<![\w.@-])(?:[a-z0-9](?:[\w-]*\w)?\.)+[a-z][a-z0-9-]*[a-z0-9](?![\w-])")
Identity = tuple[str, str, list[str]]        # kind of pseudonym, original text, and its words to hide everywhere
# The usual names of the ports of a switch. Administrators also write descriptions there.
_PORT_NAME = re.compile(
    r"(?:(?:(?:tengigabit|fortygigabit|gigabit|fast)?ethernet|twentyfivegige|hundredgige|port-channel|port|vlan|"
    r"trunk|bond|ether|sfp|combo|lan|wan|eth|swp|igb|igc|gi|fa|te|twe|fo|hu|po|[gxe][et]-) ?)?\d+(?:[/.:]\d+){0,4}|"
    r"(?:tcp|udp|sctp)/\d+", re.I)
_INTERFACE = re.compile(r"lo|(?:eth|eno|ens|enp|wlan|wlp|wlo)\d[\da-z]{0,8}|"
                        r"(?:docker|virbr|bond|tun|tap|wg|ppp)\d{1,3}|(?:Ethernet|Wi-Fi|WLAN)(?: \d{1,3})?")
# Options of Nmap, with the numbers that can be glued to them, and the values that are public.
_OPTION = re.compile(r"\s(-(?:s[A-Zn]{1,6}|P[A-Zn]{1,2}|o[AGMNSX]|i[LR]|v{1,4}|d{1,4}|[6AFORSTVDbeghnpr])"
                     r"(?:\d[\d,:TUS-]*|-)?|--[a-z][a-z0-9-]*)(?=[\s=]|$)")
_NUMBERS = re.compile(r"-|(?:[TUS]:)?\d[\d,:TUS-]*|\d+(?:\.\d+)?(?:ms|[smhKMG])")
_CATEGORIES = FORBIDDEN | SENSITIVE | {"default", "discovery", "safe", "version"}


def simplified(name: str) -> str:
    return name.strip().rstrip(".").casefold()


@cache
def _vocabulary() -> frozenset[str]:
    """Words that name nobody: public products, makers, protocols, and the sentences of this program.

    A device called "ubuntu" or "gateway" must not change the name of a system or the role of a router.
    """
    products = json.loads((config.DATA / "support.json").read_text("utf-8"))["products"].values()
    intel = resources.files("ruxnetmap.intel")
    makers = tomllib.loads(intel.joinpath("vendors.toml").read_text("utf-8"))
    names = [*(p["title"] for p in products), *(m["name"] for m in (*makers["vendor"], *makers["prefix"])),
             # What the classification looks for in the announcements: iPhone, LaserJet or ThinkPad.
             *re.findall(r"match = '([^'\n]+)'", intel.joinpath("rules.toml").read_text("utf-8")),
             *(form for kind in DeviceType for form in (kind.value, kind.label)), *protocols(),
             *(text for r in RULES.values() for text in (r.title, r.meaning, r.impact, r.fix)),
             *words.ATTRIBUTES.values(), *(text for _domain, terms in GLOSSARY for pair in terms for text in pair)]
    return frozenset(w.casefold() for name in names for w in re.findall(r"[^\W\d_]{2,}", name))


@cache
def protocols() -> frozenset[str]:
    """Names of services and of scripts, written in the program itself."""
    return frozenset(filter(None, map(usual_name, range(1, 65_536)))) | REVIEWED.keys()


def spellings(word: str) -> tuple[str, ...]:
    """A name as it is compared: without its accents, and with "ue" for "ü". An account rarely has accents."""
    low = word.casefold()
    if low.isascii():
        return (low,)
    forms = low, low.translate({ord("ä"): "ae", ord("ö"): "oe", ord("ü"): "ue"})
    return tuple(dict.fromkeys("".join(c for c in unicodedata.normalize("NFKD", x) if not unicodedata.combining(c))
                               for x in forms))


@lru_cache(4096)
def _system(word: str) -> bool:
    """Whether this word is, by itself, the name of an operating system."""
    return word in osnames.short(word).casefold().split()


class Pseudonyms:
    """What replaces each name, address and free text."""

    def __init__(self, plan: Plan, texts: str, devices: dict[str, list[str]], *, site: str, hosts: Iterable[str],
                 domains: Iterable[str], services: Iterable[str], products: Iterable[str],
                 identities: Iterable[Identity] = ()):
        """`texts` is everything the originals say. A detection gave the names of the services and products."""
        self.plan, self.services = plan, protocols() | set(services)
        self.words = set(re.findall(r"[\w-]+", texts.casefold()))      # A pseudonym is never one of them.
        self.cards = {mac: "" for text in re.findall(_MAC, texts) if (mac := parse_mac(text))}
        self.digits = max(2, len(str(len(devices))))
        self.labels: dict[str, dict[str, str]] = {}
        self.numbers: dict[str, count[int]] = {}
        self.public = _vocabulary() | {w for name in products for w in re.findall(r"[^\W_]+", name.casefold())}
        self.devices = {key: self.label("device", key) for key in devices}
        self.names: dict[str, str] = {}               # every form of the names of the devices
        self.own: dict[str, set[str]] = {}
        self.bare: set[str] = set()                   # names that were also given without a domain
        self.short: dict[str, str] = {}               # other hosts of the same domains, without their domain
        for key, given in devices.items():
            plain = {name for name in map(simplified, given) if name and not _address(name)}
            self.own[key] = plain | {short for name in plain if not (short := name.partition(".")[0]).isdigit()}
            self.bare |= {name.partition(".")[0] for name in plain if name.partition(".")[2] in ("", "local")}
            for form in self.own[key]:
                self.names.setdefault(form, self.devices[key])
        for host in map(simplified, hosts):
            if host not in PUBLIC and not _address(host) and not self.known(host):
                self.label("name", host)
        known = [*(name.partition(".")[2] for name in (*self.names, *self.labels.get("name", ()))),
                 *map(simplified, domains)]
        mine = dict.fromkeys(filter(None, known))
        for host in dict.fromkeys(_HOST.findall(texts.casefold())):
            name, _dot, domain = host.partition(".")
            if domain in mine and name not in self.names and self._telling(name) and name not in _SHARED:
                self.short.setdefault(name, self.known(host) or self.label("name", host))
        self._site_words(site, mine, identities)

    def _site_words(self, site: str, domains: Iterable[str], identities: Iterable[Identity]) -> None:
        """Names to find inside longer words: "company" in "Company-Portal", because of "www.company.ch"."""
        self.marks = {form: new for name, new in self.names.items() if self._telling(name)
                      for form in spellings(name)}
        self.roots: dict[str, str] = {}
        # Short words of a sentence are too frequent, unless they are written as an acronym.
        own = [w for w in re.findall(r"[^\W_]+", site) if len(w) > 3 or w.isupper()]
        for kind, name, parts in (("site", site, own), *(
                ("domain", d, d.split(".")[:-1] or [d]) for d in domains), *identities):
            for part in (*parts, *_glued(parts)):
                if self._telling(part.casefold()) and part.casefold() not in _SHARED:
                    for form in spellings(part):
                        self.marks.setdefault(form, self.label(kind, name))
                        if kind in _ROOTS and len(form) >= _ROOT:
                            self.roots.setdefault(form, self.marks[form])
        self.starts = {_PIECES.findall(mark)[0] for mark in self.marks}
        # Names that a pass on words cannot find, such as "Jane's phone", by their first word.
        self.phrases: dict[str, list[str]] = {}
        for name in sorted(self.names, key=len, reverse=True):
            if not re.fullmatch(r"\w(?:[\w.-]*\w)?", name) and (first := re.search(r"\w+", name)):
                self.phrases.setdefault(first[0], []).append(name)

    def _telling(self, word: str) -> bool:
        """Whether a word is worth hiding: long enough, not a number, and not known to everybody."""
        return len(word) > 2 and not word.isdigit() and word not in self.public and not _system(word)

    # Values

    def label(self, kind: str, text: str) -> str:
        """The same text always becomes the same pseudonym, "person-02" for example."""
        key = " ".join(text.split()).casefold()
        if key in ("", "-"):
            return text
        known = self.labels.setdefault(kind, {})
        if key not in known:
            digits = self.digits if kind == "device" else 2
            known[key] = next(name for i in self.numbers.setdefault(kind, count(1))
                              if (name := f"{kind}-{i:0{digits}}") not in self.words)
        return known[key]

    def card(self, text: str) -> str:
        """Another hardware address, with the prefix of the manufacturer when it is a real one."""
        mac = parse_mac(text)
        if mac is None:
            return text       # Broadcast and multicast addresses identify nobody.
        if not self.cards.get(mac):
            prefix = "02:00:00" if is_local(mac) else mac[:8]
            self.cards[mac] = next(new for i in self.numbers.setdefault("card", count(1)) if (
                new := f"{prefix}:{i >> 16 & 255:02X}:{i >> 8 & 255:02X}:{i & 255:02X}") not in self.cards)
        return self.cards[mac]

    def name(self, text: str, device: str = "") -> str:
        """A name of a device gives its pseudonym. Another name gets its own."""
        plain = simplified(text)
        if plain in ("", "-") or plain in PUBLIC:
            return text
        if _address(plain):
            return self.address(plain)
        if not self.own.get(device, set()).isdisjoint(self._forms(plain)):
            return self.devices[device]
        return self.known(plain) or self.label("name", plain)

    def known(self, plain: str) -> str:
        """The pseudonym of a name already met, in the inventory or in a certificate."""
        return next((self.names[f] for f in self._forms(plain) if f in self.names), "") or \
            self.labels.get("name", {}).get(plain, "") or self.short.get(plain, "")

    def _forms(self, plain: str) -> list[str]:
        """A name with or without its domain. The same name in another domain designates another host."""
        host, _dot, domain = plain.partition(".")
        return [plain, host] if domain and (domain == "local" or host in self.bare) else [plain]

    def address(self, text: str) -> str:
        """An address, an address with the length of its network, or a network."""
        text = ZONE.sub("", text)
        try:
            found = ip_interface(text)
        except ValueError:
            return text       # A time or a version, not an address.
        if "/" not in text:
            return str(self.plan.address(found.ip))
        if found.ip == found.network.network_address:
            return str(self.plan.network(found.network))
        return f"{self.plan.address(found.ip)}/{found.network.prefixlen}"

    # Texts

    def rewrite(self, text: str, how: str, device: str = "") -> str:
        """Write a text in the way chosen for its field, which `privacy` explains, or as the operator typed it."""
        if not text:
            return text
        if how == "name":
            return ", ".join(x if x in self.services else self.name(x, device) for x in text.split(", "))
        if how == "address":
            return ", ".join(self.card(x) if parse_mac(x) else self.address(x) if PLACE.fullmatch(x) else
                             self.name(x, device) for x in text.split(", "))
        if how in ("interface", "port"):
            if PLACE.fullmatch(text):
                return self.rewrite(text, "address")
            usual = _INTERFACE.fullmatch(text) or (how == "port" and _PORT_NAME.fullmatch(text))
            return text if usual else self.label(how, text)
        if how not in ("keep", "version", "place", "typed"):
            return self.label(how, text)
        if self.phrases:
            low = text.casefold()
            for word in sorted(self.phrases.keys() & set(re.findall(r"\w+", low))):
                for phrase in self.phrases[word]:
                    if phrase in low:
                        text = re.sub(re.escape(phrase), self.names[phrase], text, flags=re.I)
        return _TOKEN.sub(lambda match: self._token(match, how), text)

    def _token(self, m: re.Match[str], how: str) -> str:
        text, plain = m[0], simplified(m[0])
        product = how in ("keep", "version")        # Its numbers and its dots are rarely the ones of a host.
        if m["quoted"]:
            return text[0] + self._quoted(text[1:-1], how) + text[-1]
        if m["url"]:
            if m["site"].casefold() in PUBLIC:
                return text
            page = self.label("page", m["page"]) if len(m["page"] or "") > 1 else ""
            return f"{text.partition(':')[0]}://{self.name(m['site'].strip('[]'))}{m['port'] or ''}/{page}"
        if m["mail"]:
            return text if plain.partition("@")[2] in PUBLIC else self.label("person", text)
        if m["file"]:
            return self.label("file", text)
        if m["identifier"]:
            return text if how == "version" else self.label("identifier", text)
        if m["mac"]:
            return self.card(text)
        if m["ip"]:
            return self._dotted(text, how) if product else self.address(text)
        # "Node.js" and "2.4.57.el9" only look like the names of hosts.
        if m["host"] and (not product or (plain.count(".") > 1 and not plain[0].isdigit())):
            return self.name(text)
        return self._word(text)

    def _quoted(self, inside: str, how: str) -> str:
        """What a system quotes is a value, and not a word of its sentence."""
        if _PATH.match(inside):
            return self.label("file", inside)
        new = self.rewrite(inside, how)
        ordinary = not any(map(self._telling, re.findall(r"[^\W_]+", inside.casefold())))
        if new != inside or how != "place" or ordinary:
            return new
        return self.label("text", inside) if " " in inside else self.name(inside)

    def _word(self, text: str) -> str:
        """A word stays, unless it names a device or contains a name that belongs to this site."""
        plain = simplified(text)
        if plain in self.public or plain.isdigit() or _system(plain):
            return text
        if new := self.known(plain):
            return new
        pieces = _PIECES.findall(text)
        out, i = "", 0
        while i < len(pieces):
            if spellings(pieces[i])[0] in self.starts:
                for end in range(min(len(pieces), i + 12), i, -1):       # The longest name first.
                    if mark := self._mark(pieces[i:end]):
                        out, i = out + mark, end
                        break
                else:
                    out, i = out + pieces[i], i + 1
            else:
                out, i = out + self._rooted(pieces[i]), i + 1
        return out

    def _mark(self, pieces: list[str]) -> str:
        """The pseudonym of a name written in one word or in several, with any separator."""
        whole = "".join(pieces)
        glued = "".join(p for p in pieces if p[0].isalnum())
        return next((self.marks[form] for word in (whole, glued) for form in spellings(word)
                     if form in self.marks), "") if whole[-1].isalnum() else ""

    def _rooted(self, piece: str) -> str:
        """A word that starts or ends with a name, as an account does."""
        if len(piece) <= _ROOT or piece.casefold() in self.public:
            return piece
        return next((self.roots[part] for form in spellings(piece) for size in range(len(form) - 1, _ROOT - 1, -1)
                     for part in (form[:size], form[-size:]) if part in self.roots), piece)

    def _dotted(self, text: str, how: str) -> str:
        """An address inside a product name, or a version that looks like one.

        Renumbering a version would write a false one. When nothing tells, the number is hidden.
        """
        try:
            found = ip_interface(ZONE.sub("", text)).ip
        except ValueError:
            return text
        if found.version == 6 or self.plan.covers(found):
            return self.address(text)
        return text if how == "version" or constant(found) else self.label("number", text)

    def command(self, command: str) -> str:
        """The arguments of Nmap. A file or a folder can name a person or a customer: only public words stay."""
        out = "nmap"
        parts = _OPTION.split(command)[1:]
        for option, value in zip(parts[::2], parts[1::2]):
            if option == "--datadir":
                continue                                  # It only has a meaning on the computer of the scan.
            found = [" ".join(self._argument(w) for w in group) if public else self.label("text", " ".join(group))
                     for public, group in groupby(value.lstrip("=").split(), lambda w: self._argument(w) != "")]
            out += f" {option}{'=' if value.startswith('=') else ' ' if found else ''}{' '.join(found)}"
        return out

    def _argument(self, word: str) -> str:
        """A public value, an address with its new number, or nothing."""
        if _NUMBERS.fullmatch(word) or all(x in REVIEWED or x in _CATEGORIES for x in word.split(",")):
            return word
        return self.rewrite(word, "address") if PLACE.fullmatch(word) else ""

    def typed(self, text: str) -> str:
        """A text of the operator for this report, without the values that the workspace knows."""
        known = {key: new for group in self.labels.values() for key, new in group.items()}
        low = text.casefold()
        for key in sorted((k for k in known if len(k) > 2 and k in low), key=len, reverse=True):
            if key not in self.public:
                text = re.sub(rf"(?<!\w){re.escape(key)}(?!\w)", known[key], text, flags=re.I)
        return self.rewrite(text, "typed")


def _glued(words: list[str]) -> Iterator[str]:
    """Consecutive words without the space between them: "JeanPierre" for "Jean-Pierre Doe"."""
    for size in range(2, min(5, len(words) + 1)):
        for i in range(len(words) - size + 1):
            yield "".join(words[i:i + size])


def _address(name: str) -> bool:
    """Some sources give the address of a device as its name."""
    try:
        ip_address(ZONE.sub("", name))
    except ValueError:
        return False
    return True
