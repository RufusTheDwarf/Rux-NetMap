"""Nmap XML reports from any origin, read by the same reader as our own scans.

A report is replayed as it happened, with its dates, its version and its arguments. It proves which
addresses and which ports were tested, so an absence is only concluded from what it contains.
"""
from __future__ import annotations

import codecs
import re
from functools import lru_cache
from xml.parsers.expat import ExpatError

from ruxnetmap import config
from ruxnetmap.core.errors import ImportRejected, ScopeError
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.model import IP, HostRecord
from ruxnetmap.core.ports import parse_ports
from ruxnetmap.interop import Imported
from ruxnetmap.interop.intake import Entry, Intake, counted
from ruxnetmap.interop.source import Source
from ruxnetmap.scanners.nmap import NmapReport
from ruxnetmap.scope.targets import AddressSet

_BLOCK = 1 << 18
# An account and its password never reach the database. They can be in these arguments, which Nmap accepts with one
# or two dashes and where it protects a quotation mark with a backslash, and in the results of its scripts: those
# that look for accounts, those that read a configuration, and any other one that writes "Password: ...".
_SECRET = re.compile(r"""(--?(?:script-args|prox(?:y|ies)))([ =])("(?:[^"\\]|\\.)*(?:"|\\?$)|'[^']*'|\S+)""")
_ACCOUNTS = re.compile(r"(?<!dns-)brute|creds|accounts|password|passwd|getpass|dump-hashes|dir-traversal|"
                       r"ios-config|ipmi-conf")
_FOUND = re.compile(r"\bvalid credentials|(?<!no )credentials found|"
                    r"pass(?:word|wd|phrase)[ \t]*[:=][ \t]*(?!(?:no|yes|true|false|none|required|0|1)\b)\S|"
                    r"\bhash:[ \t]*[0-9a-f]{32}|^[\w-]+:\$\d|://[^/\s:@]+:[^/\s@]+@", re.I | re.M)
# Codes of expat: no element found, unclosed token, partial character, unclosed CDATA section.
_CUT = frozenset({3, 5, 6, 20})
# Junk after document element, and XML declaration not at start: the option --append-output was used.
_SEVERAL = frozenset({9, 17})


def matches(source: Source) -> bool:
    return source.is_text and source.start.startswith("<") and "<nmaprun" in source.start


def load(intake: Intake) -> Imported:
    source = intake.source
    source.limit(config.MAX_XML_BYTES)
    report = NmapReport()
    hosts: dict[IP, HostRecord] = {}
    unreachable: dict[IP, HostRecord] = {}
    listed: set[IP] = set()
    tested: set[IP] = set()
    accounts: set[str] = set()
    broken: Message | None = None

    def drain() -> None:
        """Take the hosts that the reader has closed."""
        for record in report.pending:
            assert record.ip is not None
            if intake.permits(record.ip):
                listed.add(record.ip)
                if record.reason != "user-set":     # With -Pn, Nmap assumes the presence and does not test it.
                    tested.add(record.ip)
            if record.state == "down" and "unreach" in record.reason:
                unreachable[record.ip] = record
            if record.state != "up":
                continue
            _check_ports(record)
            accounts.update(_without_accounts(record))
            for service in record.services:
                service.source = report.scanner or "nmap"      # masscan writes its reports in the same format.
            if (known := hosts.setdefault(record.ip, intake.observed(record))) is not record:
                known.merge(record)
        report.pending.clear()

    read = 0
    try:
        for data in source.blocks(_BLOCK):
            report.feed(_undeclared(data) if source.wide and not read else data)
            drain()
            read += len(data)
            intake.step(read / source.size)
        report.close()
    except ImportRejected as exc:
        drain()
        if not isinstance(exc.__cause__, ExpatError):
            raise
        if not hosts:
            raise ImportRejected('"{name}" stops or is damaged before the first complete device.',
                                 name=source.name) from exc
        broken = _explain(exc.__cause__)
    if broken is None and report.error:
        broken = Message.of("Nmap stopped before the end of this scan: {reason}", reason=report.error)
    elif broken is None and not report.finished:
        broken = Message(N_("This report has no end: the scan was interrupted."))
    if broken is not None:
        intake.notices.append(broken)
    if not hosts:
        intake.notices.append(Message(N_("No device answered in this report.")))
    if accounts:
        intake.notices.append(Message.of("The results of these scripts show accounts or passwords and were not "
                                         "kept: {names}.", names=", ".join(sorted(accounts)[:20])))
    if silent := len(listed - hosts.keys()):
        intake.notices.append(counted(silent, N_("One tested address gave no sign of life and was not added."),
                                      N_("{count} tested addresses gave no sign of life and were not added.")))
    if late := len(report.timed_out):
        intake.notices.append(counted(
            late, N_("Nmap gave up on one device before the end. Its other ports are unknown."),
            N_("Nmap gave up on {count} devices before the end. Their other ports are unknown.")))
    known = {r[0] for r in intake.ws.db.rows("SELECT ip FROM addresses WHERE current = 1")}
    records = [*hosts.values(), *(intake.observed(r) for ip, r in unreachable.items()
                                  if ip not in hosts and str(ip) in known)]
    dates = [r.seen_at for r in records]
    started = intake.date(report.started, min(dates, default=""))
    return intake.store(
        (Entry([r]) for r in records), started=started,
        finished=intake.date(report.ended, max(dates, default=started)),
        status="completed" if report.finished else "interrupted",
        tools={report.scanner.replace("nmap", "Nmap") or "Nmap": report.version} if report.version else {},
        coverage={"commands": [_SECRET.sub(r"\1\2(hidden)", report.arguments)],
                  "probed": AddressSet.of(*tested).dump()})


def _undeclared(data: bytes) -> bytes:
    """PowerShell converts the output of Nmap to UTF-16, and keeps the first line, which announces UTF-8."""
    codec = "utf-16-le" if data.startswith(codecs.BOM_UTF16_LE) else "utf-16-be"
    line, end, rest = data[2:].partition("?>".encode(codec))
    return data[:2] + rest if end and line.decode(codec, "replace").lstrip().startswith("<?xml") else data


def _explain(error: ExpatError) -> Message:
    if error.code in _SEVERAL:
        return Message(N_("The file contains several reports. Only the first one was read."))
    if error.code in _CUT:
        return Message(N_("The report stops before its end: the scan was interrupted, or the file was cut. The "
                          "devices that are complete were kept."))
    return Message.of("The file is damaged at line {line}. Only the devices before it were read.",
                      line=error.lineno)


def _without_accounts(record: HostRecord) -> set[str]:
    """Remove the results that show accounts, and return the names of their scripts."""
    def shows(name: str, text: str) -> bool:
        return _ACCOUNTS.search(name) is not None or _FOUND.search(text) is not None
    found = {f.method for f in record.facts if f.attribute == "nmap.script" and shows(f.method, f.value)}
    record.facts = [f for f in record.facts if f.attribute != "nmap.script" or f.method not in found]
    for service in record.services:
        results = service.details.get("scripts", {})
        for name in [name for name, text in results.items() if shows(name, text)]:
            found.add(name)
            del results[name]
    return found


@lru_cache(256)
def _valid(ports: str) -> bool:
    try:
        return bool(parse_ports(ports))
    except ScopeError:
        return False


def _check_ports(record: HostRecord) -> None:
    """A list of ports that cannot be read proves nothing."""
    if not all(_valid(text) for name, text in record.ports.items() if not name.endswith(".rest")):
        record.ports = {}
