"""Reading of network equipment over SNMP, with the accounts that the administrator declared for it.

SNMPv3 with authentication and encryption is the normal case. Nothing is guessed: no usual community, no second
account after a refusal, and no request that writes. An account is only presented to the addresses of its entry,
inside the plan, after the check of the guard and through a socket tied to the confirmed interface.

An entry can come from the workspace of somebody else. Its passwords are only used once they were typed on this
computer for these very addresses.
"""
from __future__ import annotations

import asyncio
import re
import secrets as random
import time
import traceback
from collections import defaultdict
from collections.abc import Callable, Coroutine, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from ipaddress import ip_network
from typing import TYPE_CHECKING, Any, Protocol

from ruxnetmap.core.errors import RuxError, TargetDenied
from ruxnetmap.core.evidence import SHARED
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.model import IP, HostRecord, LinkFact, PortState, ServiceFact
from ruxnetmap.core.ports import format_ports
from ruxnetmap.core.secrets import Secret, SecretStore, check
from ruxnetmap.core.tasks import bounded_map
from ruxnetmap.core.text import clean
from ruxnetmap.discovery.context import Context, Line
from ruxnetmap.discovery.mib import (
    OIDS,
    REPLACES,
    SCALARS,
    TABLES,
    Equipment,
    Oid,
    Value,
    Walk,
    interpret,
    spread,
    vlan_names,
)
from ruxnetmap.discovery.mib.values import octets
from ruxnetmap.scope.targets import AddressSet, Network

if TYPE_CHECKING:
    from ruxnetmap.scope.plan import ScanPlan
    from ruxnetmap.storage.workspace import Workspace

PORT = 161
WAIT, RETRIES = 2.0, 1             # seconds for an answer: a small processor can be slow on a long table
EXCHANGE = 6                       # answers awaited at most by one request: SNMPv3 can agree on the time first
GROUP, REPETITIONS = 7, 25         # objects, then rows, asked in one request
MESSAGE = 1_472                    # bytes: what crosses an Ethernet network in one piece (RFC 3417, 3.2)
VALUE = 4_096                      # bytes kept of one value
SECONDS, BYTES = 180.0, 8 << 20    # for all the tables of one device. 16 000 learned addresses take 1 MB
WORKERS, READERS = 32, 8           # a contact waits, a reading computes: too many at once would all be late
SILENT_VLANS = 8                   # VLANs without an answer, after which the next ones are not asked
MAX_NETWORKS, MAX_ENTRIES = 64, 200
LISTED = 8                         # addresses or tables written in one notice

# The names are the ones of Net-SNMP. The variants with a C extend the key as Cisco does.
AUTHENTICATIONS = {"SHA-512": "USM_AUTH_HMAC384_SHA512", "SHA-384": "USM_AUTH_HMAC256_SHA384",
                   "SHA-256": "USM_AUTH_HMAC192_SHA256", "SHA-224": "USM_AUTH_HMAC128_SHA224",
                   "SHA-1": "USM_AUTH_HMAC96_SHA", "MD5": "USM_AUTH_HMAC96_MD5"}
ENCRYPTIONS = {"AES-256": "USM_PRIV_CFB256_AES_BLUMENTHAL", "AES-256-C": "USM_PRIV_CFB256_AES",
               "AES-192": "USM_PRIV_CFB192_AES_BLUMENTHAL", "AES-192-C": "USM_PRIV_CFB192_AES",
               "AES-128": "USM_PRIV_CFB128_AES", "3DES": "USM_PRIV_CBC168_3DES", "DES": "USM_PRIV_CBC56_DES"}
OBSOLETE = frozenset({"MD5", "DES", "3DES"})


# Accesses declared by the administrator

@dataclass(frozen=True, slots=True)
class SnmpAccess:
    """One account and the only addresses it can be presented to. Its passwords are in the store of secrets."""
    name: str
    networks: tuple[Network, ...]
    version: str = "3"               # "3", or "2c" when the equipment knows nothing else
    user: str = ""
    auth: str = "SHA-256"
    priv: str = "AES-128"            # empty when the administrator accepts readings without encryption
    context: str = ""
    port: int = PORT
    weak: bool = False               # the administrator accepted the weakness of this entry
    id: str = ""

    @classmethod
    def parse(cls, name: str, addresses: str, **options: Any) -> SnmpAccess:
        """An entry from the text of a form: addresses and networks separated by spaces or commas."""
        found: list[Network] = []
        for text in re.split(r"[\s,;]+", addresses.strip()):
            try:
                found.append(ip_network(text))
            except ValueError:
                raise RuxError("{text}: enter an address such as 192.168.1.2, or an exact network such as "
                               "192.168.1.0/24.", text=clean(text, 80)) from None
        return cls(name, tuple(dict.fromkeys(found)), **options).validated()

    def validated(self) -> SnmpAccess:
        if not (name := clean(self.name, 60)):
            raise RuxError("An SNMP access needs a name.")
        if not self.networks or len(self.networks) > MAX_NETWORKS:
            raise RuxError("An SNMP access has between 1 and {limit} addresses or networks.", limit=MAX_NETWORKS)
        if self.version not in ("3", "2c"):
            raise RuxError("The SNMP version is 3 or 2c.")
        if not 1 <= self.port <= 65535:
            raise RuxError("A port is between 1 and 65535.")
        if len(self.context.encode()) > 32 or not self.context.isprintable():
            raise RuxError("An SNMP context has at most 32 characters.")
        if self.version == "3":
            if not 1 <= len(self.user.encode()) <= 32 or not self.user.isprintable():
                raise RuxError("An SNMPv3 user has between 1 and 32 characters.")
            if self.auth not in AUTHENTICATIONS:
                raise RuxError("The authentication is one of: {names}.", names=", ".join(AUTHENTICATIONS))
            if self.priv and self.priv not in ENCRYPTIONS:
                raise RuxError("The encryption is one of: {names}.", names=", ".join(ENCRYPTIONS))
        if (weakness := self.weakness) and not self.weak:
            raise RuxError("{weakness} Accept it explicitly, or choose SNMPv3 with SHA-256 and AES-128.",
                           weakness=weakness)
        return replace(self, name=name, id=self.id or random.token_hex(4))

    @property
    def weakness(self) -> Message | None:
        if self.version == "2c":
            return Message(N_("SNMPv2c sends its community and the tables in clear."))
        if not self.priv:
            return Message(N_("Without encryption, anybody on the path can read the tables."))
        if old := [name for name in (self.auth, self.priv) if name in OBSOLETE]:
            return Message.of("{names} can be broken today.", names=", ".join(old))
        return None

    @property
    def addresses(self) -> AddressSet:
        return AddressSet.of(*self.networks)

    @property
    def secrets(self) -> tuple[str, ...]:
        """Kinds of secrets this entry needs: auth, priv or community."""
        return ("community",) if self.version == "2c" else ("auth", "priv") if self.priv else ("auth",)

    @property
    def use(self) -> str:
        """Where its passwords go, and under which protection: all of it, except its name and its identifier."""
        return "\n".join((*sorted(map(str, self.networks)), self.version, self.user, self.auth, self.priv,
                          self.context, str(self.port)))

    def dump(self) -> dict[str, Any]:
        return asdict(self) | {"networks": [str(n) for n in self.networks]}

    @classmethod
    def load(cls, data: Mapping[str, Any]) -> SnmpAccess:
        """An entry read from the database, which can come from the archive of somebody else."""
        try:
            known = {k: data[k] for k, kind in {"name": str, "version": str, "user": str, "auth": str, "priv": str,
                                                "context": str, "port": int, "weak": bool, "id": str}.items()
                     if isinstance(data.get(k), kind)}
            if not re.fullmatch(r"[0-9a-f]{8}", known["id"]):
                raise ValueError("This identifier was not given here.")
            return cls(networks=tuple(ip_network(n) for n in data["networks"]), **known).validated()
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise RuxError(_DAMAGED) from exc


_DAMAGED = N_("An SNMP access of this workspace is damaged and is not used. Enter it again.")


def accesses(ws: Workspace) -> tuple[SnmpAccess, ...]:
    """The usable entries of a workspace. A damaged one is left out, and announce() tells it."""
    return _entries(ws)[0]


def damaged(ws: Workspace) -> list[Message]:
    """Why some entries are not used, one sentence for each of them."""
    return _entries(ws)[1]


def _entries(ws: Workspace) -> tuple[tuple[SnmpAccess, ...], list[Message]]:
    found: dict[str, SnmpAccess] = {}
    problems = []
    stored = ws.setting("snmp")
    for data in stored[:MAX_ENTRIES] if isinstance(stored, list) else [stored]:
        try:
            access = SnmpAccess.load(data)
            if access.id in found:             # The passwords of the first one would serve the second one.
                raise RuxError(_DAMAGED)
            found[access.id] = access
        except RuxError as exc:
            problems.append(exc.message)
    return tuple(found.values()), problems


def save(ws: Workspace, access: SnmpAccess, *, auth: str = "", priv: str = "", community: str = "") -> SecretStore:
    """Add an entry, or replace the one that has the same identifier. A secret left empty stays as it was.

    `permanent` and `notice` of the returned store tell where the secrets are.
    """
    access, store = access.validated(), SecretStore(ws.id)
    entries = accesses(ws)
    before = next((a for a in entries if a.id == access.id), access)
    others = [a for a in entries if a.id != access.id]
    if any(a.name.casefold() == access.name.casefold() for a in others):
        raise RuxError("Another SNMP access is already called {name}.", name=access.name)
    for other in others:
        if common := set(other.networks) & set(access.networks):
            # Two accounts for one device would mean trying the second after a refusal of the first.
            raise RuxError("{network} already belongs to the SNMP access {name}.", network=min(map(str, common)),
                           name=other.name)
    if len(others) >= MAX_ENTRIES:
        raise RuxError("A workspace has at most {limit} SNMP accesses.", limit=MAX_ENTRIES)
    given = {"auth": auth, "priv": priv, "community": community}
    needed = _needed(ws, access, given)
    for kind, secret in needed.items():
        if given[kind] or access.use != before.use:
            store.set(_secret(access, kind), secret.reveal(), access.use)
    ws.set_setting("snmp", [a.dump() for a in (*others, access)])
    _erase(store, access, set(before.secrets) - needed.keys())
    return store


def _needed(ws: Workspace, access: SnmpAccess, given: Mapping[str, str]) -> dict[str, Secret]:
    """The secrets of an entry that is entered or changed: the ones just typed, otherwise the ones it had."""
    found, known = {}, _known(ws, access)
    for kind in access.secrets:
        if text := given[kind]:
            if kind != "community" and len(text) < 8:
                raise RuxError("An SNMPv3 password has at least 8 characters.")
            check(text)
            found[kind] = Secret(text)
        elif kind in known:
            found[kind] = known[kind]
        else:
            raise RuxError(_ABSENT[kind])
    return found


def _known(ws: Workspace, access: SnmpAccess) -> dict[str, Secret]:
    """The secrets typed here for the recorded entry, which can be about to change."""
    store = SecretStore(ws.id)
    recorded = next((a for a in accesses(ws) if a.id == access.id), access)
    return {k: secret for k in access.secrets if (secret := store.get(_secret(access, k), recorded.use))}


def remove(ws: Workspace, access_id: str) -> None:
    """Erase the secrets of an entry, then forget it. It stays when the system does not confirm, to try again."""
    entries, store = accesses(ws), SecretStore(ws.id)
    for access in entries:
        if access.id == access_id:
            _erase(store, access, access.secrets)
    ws.set_setting("snmp", [a.dump() for a in entries if a.id != access_id])


def forget(ws: Workspace) -> None:
    """Erase the secrets of a workspace that goes to the trash. Brought back, it would not find them any more."""
    store = SecretStore(ws.id)
    for access in accesses(ws):
        _erase(store, access, _ABSENT)


def missing(ws: Workspace, access: SnmpAccess) -> tuple[str, ...]:
    """Kinds of secrets to ask for: this session does not know them, or they were typed for something else."""
    known = _known(ws, access)
    return tuple(kind for kind in access.secrets if kind not in known)


_ABSENT = {"auth": N_("This access needs its authentication password."),
           "priv": N_("This access needs its encryption password."),
           "community": N_("This access needs its community.")}


def _secret(access: SnmpAccess, kind: str) -> str:
    return f"snmp/{access.id}/{kind}"


def _erase(store: SecretStore, access: SnmpAccess, kinds: Iterable[str]) -> None:
    for kind in kinds:
        store.delete(_secret(access, kind))


def announce(ws: Workspace, plan: ScanPlan) -> list[Message]:
    """What the operator reads before accepting a plan: how many devices are questioned, and what prevents it."""
    found = _entries(ws)[1]
    if not plan.snmp:
        return found
    ready = []
    for access in plan.snmp:
        if missing(ws, access):
            found.append(Message.of("SNMP access {name}, {addresses}: its password is not known in this session, "
                                    "so its devices are not questioned. Enter it again.", name=access.name,
                                    addresses=_listed(str(access.addresses).split(", "))))
            continue
        ready.append(access)
        if access.weakness:
            found.append(Message.of("SNMP access {name}: {weakness}", name=access.name, weakness=access.weakness))
    if ready:
        concerned = AddressSet.of(*(n for a in ready for n in a.networks)) & plan.targets
        count, names = concerned.count, ", ".join(a.name for a in ready)
        text = N_("{count} addresses belong to an SNMP access. The devices found there are questioned, without "
                  "writing anything, with: {names}.")
        if concerned - plan.listed:
            # Nobody tests a whole IPv6 network, so its size would not mean anything.
            text = N_("The devices found on the networks of the SNMP accesses are questioned, without writing "
                      "anything, with: {names}.")
        elif count == 1:
            text = N_("One device is questioned over SNMP, without writing anything, with the access {names}.")
        found.insert(0, Message.of(text, count=count, names=names))
        try:
            _library()
        except RuxError as exc:
            found.append(exc.message)
    return found


# One device

class _Failure(Exception):
    """The reading of one device cannot go on. The code is a key of _PROBLEMS or of _PARTIAL."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.code, self.detail = code, detail


# What each failure means, and what to do. No secret, and not even the name of the account, is repeated.
_PROBLEMS = {
    "closed": N_("the SNMP port is closed. The agent is stopped, or it listens on another port."),
    "silent": N_("no answer. The agent is stopped or filtered, or it refuses this computer."),
    "community": N_("no answer. The agent is stopped or filtered, or the community is wrong: SNMPv2c does not tell "
                    "the difference."),
    "unreachable": N_("the network answers that the device cannot be reached ({detail})."),
    "unsent": N_("this computer cannot send requests to the device ({detail})."),
    "user": N_("the device does not know the user of this access."),
    "password": N_("the authentication password is wrong, or its algorithm is not {auth}."),
    "encryption": N_("the encryption password is wrong, or its algorithm is not {priv}."),
    "undecrypted": N_("the device answers, then ignores the encrypted requests. The encryption password is "
                      "probably wrong, or its algorithm is not {priv}."),
    "context": N_("the device does not know the context of this access."),
    "unanswered": N_("the device answers, then ignores the requests. The context probably does not exist, or the "
                     "encryption is not the right one."),
    "ignored": N_("the device answers, then ignores the requests of this account."),
    "unreadable": N_("the device answers, and its answers cannot be read. Its agent has a defect, or another "
                     "program uses this port."),
    "level": N_("the device does not accept this level of security for this user."),
    "rights": N_("the account is accepted, but it has no right to read the tables."),
    "clear": N_("the account has no right to read the tables without encryption. Complete the access with the "
                "encryption password, or check the rights of this account."),
    "clock": N_("the clock of the SNMP agent is not consistent. Restart the agent."),
    "error": N_("the device answers with an error ({detail})."),
    "other": N_("the answer is not usable ({detail})."),
}
# Why a part of the tables is missing, although the device was read.
_PARTIAL = {
    "bare": N_("the account reads the description of the device, and none of its tables. Allow it to read the "
               "whole tree (.1) to know the ports and the neighbours."),
    "late": N_("the reading was stopped after {seconds} seconds. The largest tables are missing."),
    "heavy": N_("the reading was stopped after {size} MB. The largest tables are missing."),
    "stopped": N_("the device stopped answering during the reading. What was read before is kept."),
    "refused": N_("the device answers with an error when some tables are read ({detail}). The others are kept."),
    "loop": N_("a table starts again from its beginning, so its end was not read ({detail})."),
    "cut": N_("some tables are too long, and only their first rows were kept ({detail})."),
    "vlans": N_("this switch gives the learned addresses VLAN by VLAN, and these VLANs were not read: {detail}. "
                "With SNMPv3, the account needs the right to use the contexts called vlan-."),
}
_REPORTS = {"UnknownUserName": "user", "UnknownSecurityName": "user", "WrongDigest": "password",
            "AuthenticationFailure": "password", "DecryptionError": "encryption",
            "UnsupportedSecurityLevel": "level", "NotInTimeWindow": "clock",
            "EmptyResponse": "big"}           # not even one row fits in the answer (RFC 3416, 4.2.3)
_UNKNOWN_CONTEXT = "1.3.6.1.6.3.12.1.5."      # snmpUnknownContexts, RFC 3413
_TOO_BIG, _RIGHTS = 1, (6, 16)                # statuses of RFC 3416: tooBig, noAccess and authorizationError
_REFUSED = frozenset({"big", "rights", "error"})      # The device answered: another table can still be read.


def _library() -> Any:
    try:
        import cryptography  # noqa: F401  (without it, the library only fails on the first encrypted request)
        from pysnmp.hlapi.v3arch import asyncio as api
    except ImportError as exc:
        raise RuxError("The optional package {name} is not installed, so no device is questioned over SNMP. To "
                       'install it: python -m pip install "rux-netmap[snmp]".',
                       name=(exc.name or "pysnmp").partition(".")[0]) from None
    return api


class _Agent:
    """One device and one account. Nothing else in the program knows the library."""

    def __init__(self, ctx: Line, ip: IP, access: SnmpAccess, keys: Mapping[str, Secret]):
        self.ctx, self.ip, self.access = ctx, ip, access
        self.deadline = time.monotonic() + SECONDS
        self.repetitions = REPETITIONS
        self.heard, self.useful = 0, False       # bytes received, and at least one complete answer
        self.refusal: _Failure | None = None     # what the network said about the address
        self._keys = keys

    async def __aenter__(self) -> _Agent:
        self.ctx.permit(self.ip)
        self.api = _library()
        self._engine = self.api.SnmpEngine(maxMessageSize=MESSAGE)
        # The library would repeat a request without the guard, and would present a refused account again.
        self._target = await _wire(self.api, self).create((str(self.ip), self.access.port), timeout=WAIT, retries=0)
        # The library would choose a socket itself. Ours only opens for a destination that the guard accepts.
        self._line = self.ctx.udp(self.ip, self.access.port)
        self.sock = self._line.__enter__()
        return self

    async def __aexit__(self, *_: object) -> None:
        self._engine.close_dispatcher()
        self._line.__exit__(None, None, None)

    def _account(self, vlan: int) -> Any:
        api, access = self.api, self.access
        if access.version == "2c":
            # The number of a VLAN is added to the community, where SNMPv3 has a context.
            community = self._keys["community"].reveal() + (f"@{vlan}" if vlan else "")
            return api.CommunityData(community.encode(), mpModel=1)
        priv = self._keys["priv"].reveal().encode() if access.priv else None
        return api.UsmUserData(
            access.user, self._keys["auth"].reveal().encode(), priv,
            authProtocol=getattr(api, AUTHENTICATIONS[access.auth]),
            privProtocol=getattr(api, ENCRYPTIONS[access.priv]) if priv else api.USM_PRIV_NONE)

    async def _ask(self, command: Callable[..., Coroutine[Any, Any, Any]], oids: Iterable[Oid], *limits: int,
                   vlan: int = 0) -> list[tuple[Oid, Value | None]]:
        """One request, repeated when nothing comes back. The guard and the pace of the scan come before each."""
        api, context, asked = self.api, self.access.context, tuple(oids)
        if vlan and self.access.version == "3":
            context = f"vlan-{vlan}"
        attempts = RETRIES + 1
        while True:
            known = self.heard > 0
            self.ctx.permit(self.ip)
            self._check()
            answer = await self._answer(command(
                self._engine, self._account(vlan), self._target, api.ContextData(contextName=context.encode()),
                *limits, *(api.ObjectType(api.ObjectIdentity(oid)) for oid in asked), lookupMib=False))
            if answer is not None:
                break
            # The first answer of SNMPv3 only says who the device is. What was asked after it has its own attempts.
            attempts = RETRIES if self.heard and not known else attempts - 1
            if attempts <= 0:
                raise self._silence()
        failure, status, _, rows = answer
        if failure is not None:
            raise self._explained(failure)
        if int(status):
            code = "big" if int(status) == _TOO_BIG else "rights" if int(status) in _RIGHTS else "error"
            raise _Failure(code, clean(status.prettyPrint(), 60) if code == "error" else "")
        self.useful = True
        return [(tuple(oid), _plain(value)) for oid, value in rows]

    async def _answer(self, request: Coroutine[Any, Any, Any]) -> Any:
        """What came back, or nothing. A stop does not wait for it.

        The library measures the time with the clock of the computer, which can be set back in the meantime.
        """
        task, limit = asyncio.ensure_future(request), time.monotonic() + EXCHANGE * WAIT
        try:
            while not task.done():
                await asyncio.wait({task}, timeout=0.1)
                self._check()
                if time.monotonic() > limit:
                    return None
        finally:
            task.cancel()
        return None if type(task.result()[0]).__name__ == "RequestTimedOut" else task.result()

    def _check(self) -> None:
        """The stop of the operator, what the network answered, and the limits of one device."""
        self.ctx.cancel.check()
        if self.refusal is not None and not self.heard:
            raise self.refusal
        if time.monotonic() > self.deadline:
            raise _Failure("late")
        if self.heard > BYTES:
            raise _Failure("heavy")

    def _explained(self, said: Exception | str) -> _Failure:
        """What the device or the library reported. A wrong authentication always is."""
        name = said if isinstance(said, str) else type(said).__name__
        if name == "ReportPduReceived":          # Its text is the number of the counter that went up.
            known = str(said).startswith(_UNKNOWN_CONTEXT)
            return _Failure("context") if known else _Failure("other", clean(f"{name} {said}", 80))
        code = _REPORTS.get(name, "other")
        return _Failure(code, name if code == "other" else "")

    def _silence(self) -> _Failure:
        """Many agents ignore what they cannot decrypt or find. What they said before gives the reason."""
        if self.useful:
            return _Failure("stopped")
        if self.access.version == "2c":
            return _Failure("unreadable" if self.heard else "community")
        if not self.heard:
            return _Failure("silent")
        return _Failure("unanswered" if self.access.context else "undecrypted" if self.access.priv else "ignored")

    async def get(self, names: Iterable[str]) -> list[tuple[Oid, Value | None]]:
        return await self._ask(self.api.get_cmd, [(*OIDS[name], 0) for name in names])

    async def following(self, oid: Oid, vlan: int = 0) -> list[tuple[Oid, Value | None]]:
        """The rows after this one. A device that cannot send so much is asked for less."""
        while True:
            try:
                return await self._ask(self.api.bulk_cmd, [oid], 0, self.repetitions, vlan=vlan)
            except _Failure as failure:
                if failure.code != "big" or self.repetitions == 1:
                    raise
                self.repetitions = max(1, self.repetitions // 4)


def _wire(api: Any, agent: _Agent) -> Any:
    """The transport of the library over our own socket, which only talks with one device."""
    target: Any = api.UdpTransportTarget if agent.ip.version == 4 else api.Udp6TransportTarget

    class Wire(target.PROTO_TRANSPORT):  # type: ignore[misc]
        def open_client_mode(self, iface: Any = None, allow_broadcast: bool = False) -> Any:
            return self.open_server_mode(sock=agent.sock)

        def datagram_received(self, datagram: bytes, transportAddress: Any) -> None:
            agent.heard += len(datagram)
            if agent.heard <= BYTES:
                super().datagram_received(datagram, transportAddress)

        def error_received(self, exc: Exception) -> None:
            closed = isinstance(exc, ConnectionRefusedError | ConnectionResetError)
            agent.refusal = _Failure("closed") if closed else _Failure(
                "unreachable", clean(getattr(exc, "strerror", "") or type(exc).__name__, 80))

    class Target(target):  # type: ignore[misc]
        PROTO_TRANSPORT = Wire

    return Target


def _plain(value: Any) -> Value | None:
    """A basic type, or nothing when the device has no such object."""
    from pyasn1.type import univ
    if isinstance(value, univ.Null):           # Absent objects and the end of the tables. It is also a string.
        return None
    if isinstance(value, univ.ObjectIdentifier):
        return tuple(value)
    if isinstance(value, univ.OctetString):
        return bytes(value)[:VALUE]
    return int(value) if isinstance(value, univ.Integer) else None


class _Source(Protocol):
    """What the reading needs from a device: the real one, or a double in the tests."""
    async def get(self, names: Iterable[str]) -> list[tuple[Oid, Value | None]]: ...
    async def following(self, oid: Oid, vlan: int = 0) -> list[tuple[Oid, Value | None]]: ...


async def _scalars(agent: _Source, walk: Walk) -> None:
    """The description of the device. An account that reads nothing at all has no right."""
    errors: list[_Failure] = []
    for start in range(0, len(SCALARS), GROUP):
        for oid, value in await _given(agent, SCALARS[start:start + GROUP], errors):
            if value is not None:
                walk.add(oid, value)
    if not walk:
        raise _Failure("error", errors[-1].detail or "tooBig") if errors else _Failure("rights")


async def _given(agent: _Source, names: Sequence[str], errors: list[_Failure]) -> list[tuple[Oid, Value | None]]:
    """A small agent cannot send all these objects at once, or one of them has a defect: each one is then asked."""
    try:
        return await agent.get(names)
    except _Failure as failure:
        if failure.code not in ("big", "error"):
            raise
        errors.append(failure)
    return [] if len(names) == 1 else [row for name in names for row in await _given(agent, (name,), errors)]


@contextmanager
def _whole(walk: Walk, columns: Iterable[str]) -> Iterator[None]:
    """Half of a table would look like a table that became shorter, and the inventory would forget the rest."""
    try:
        yield
    except Exception:
        walk.forget(columns)
        raise


async def _tables(agent: _Source, walk: Walk, tables: Iterable[Sequence[str]] = TABLES) -> None:
    """Every table that the device has. One that it refuses does not prevent the reading of the next ones."""
    for columns in tables:
        if walk.rows(REPLACES.get(columns[0], columns[0])):
            continue
        try:
            with _whole(walk, columns):
                for name in columns:
                    await _column(agent, walk, name)
                    if not walk.rows(columns[0]):
                        break
        except _Failure as failure:
            if failure.code not in _REFUSED:
                raise
            walk.unfinished[columns[0]] = "refused"


async def _column(agent: _Source, walk: Walk, name: str, vlan: int = 0, target: str = "") -> None:
    """One column until its end, or until the device does not go forward, which would never end.

    `target` receives the rows of one VLAN: it is the column that has room for its number.
    """
    base = last = OIDS[name]
    while rows := await agent.following(last, vlan):
        for oid, value in rows:
            if value is None or oid[:len(base)] != base:
                return
            if oid <= last:
                walk.unfinished[target or name] = "loop"
                return
            last = oid
            if not walk.add((*OIDS[target], vlan, *oid[len(base):]) if target else oid, value):
                return


async def _by_vlan(agent: _Source, walk: Walk) -> str:
    """Cisco IOS gives the addresses learned in each VLAN apart, in a context that has its number.

    Returns the VLANs that were not read. The one that no port uses can stay silent, which is only a refusal when no
    other VLAN answers.
    """
    used = set(walk.numbers("vmVlan").values())
    waiting = sorted(vlan_names(walk), key=lambda vlan: (vlan not in used, vlan))
    refused: list[int] = []
    silent: list[int] = []
    answers = 0
    with _whole(walk, ("dot1qTpFdbPort", "dot1qTpFdbStatus", "dot1dTpFdbPort", "dot1dTpFdbStatus")):
        while waiting and len(silent) < SILENT_VLANS:
            vlan = waiting.pop(0)
            try:
                await _column(agent, walk, "dot1dTpFdbPort", vlan, "dot1qTpFdbPort")
                await _column(agent, walk, "dot1dTpFdbStatus", vlan, "dot1qTpFdbStatus")
                await _column(agent, walk, "dot1dBasePortIfIndex", vlan)
                answers += 1
            except _Failure as failure:
                if failure.code in ("late", "heavy"):
                    raise
                (silent if failure.code == "stopped" else refused).append(vlan)
    if missing := refused + waiting + (silent if not answers else []):
        walk.unfinished["dot1qTpFdbPort"] = "vlans"
    return format_ports(missing)


# The phase of a scan

@dataclass(slots=True)
class Harvest:
    """What the phase gives to the scan."""
    links: list[LinkFact] = field(default_factory=list)
    records: list[HostRecord] = field(default_factory=list)      # devices that nothing else had shown
    texts: dict[str, str] = field(default_factory=dict)          # tables of each device, as snmpwalk writes them
    questioned: list[str] = field(default_factory=list)          # devices that were read


@dataclass(slots=True)
class _Reading:
    ip: IP
    access: SnmpAccess
    at: str = ""
    walk: Walk = field(default_factory=Walk)
    failure: _Failure | None = None
    denied: TargetDenied | None = None                           # refused before anything left
    partial: dict[str, str] = field(default_factory=dict)        # keys of _PARTIAL, with their detail

    @property
    def causes(self) -> dict[str, str]:
        """What prevented the reading, or a part of it: keys of _PROBLEMS and of _PARTIAL, with their detail."""
        found = dict(self.partial)
        if self.failure is not None:
            found[self.failure.code] = self.failure.detail
        for why in ("refused", "loop"):
            if names := sorted(name for name, reason in self.walk.unfinished.items() if reason == why):
                found[why] = ", ".join(names)
        return found

    @property
    def device(self) -> tuple[object, ...]:
        """Addresses that answer with one engine and one name belong to one device, whose tables are read once."""
        engine = octets(self.walk.value("snmpEngineID"))
        return (engine, self.walk.text("sysName")) if engine else (self.ip,)


_Work = Callable[[_Agent, _Reading], Coroutine[Any, Any, None]]
_Keys = dict[SnmpAccess, dict[str, Secret]]


def observe(ctx: Context, records: Mapping[IP, HostRecord], secrets: SecretStore,
            progress: Callable[[int, int, str], None] = lambda done, total, detail: None) -> Harvest:
    """Question the devices that an access of the plan designates, and complete the records with their tables."""
    found, chosen = Harvest(), _chosen(ctx, records)
    if not chosen:
        return found
    try:
        _library()
    except RuxError as exc:
        ctx.issues.note("snmp:library", exc.message)
        return found
    keys: _Keys = {}
    for access in dict.fromkeys(chosen.values()):
        known = {k: secret for k in access.secrets if (secret := secrets.get(_secret(access, k), access.use))}
        if len(known) == len(access.secrets):
            keys[access] = known
        else:
            ctx.issues.note(f"snmp:secret:{access.id}", "SNMP access {name}: its password is not known in this "
                            "session, so its devices were not questioned.", name=access.name)
    contacts = [_Reading(ip, access) for ip, access in chosen.items() if access in keys]
    _each(ctx, contacts, keys, _contact, WORKERS, lambda done, ip: progress(done, 2 * len(contacts), ip))
    # The same address must read the tables in every scan, so that a new reading replaces the previous one.
    first: dict[tuple[object, ...], _Reading] = {}
    for reading in contacts:
        if reading.walk and reading.failure is None:
            first.setdefault(reading.device, reading)
    chief = list(first.values())
    _each(ctx, chief, keys, _read, READERS,
          lambda done, ip: progress(len(contacts) + done, len(contacts) + len(chief), ip))
    _conclude(ctx, records, contacts, {r.ip for r in chief}, found)
    _tell(ctx, contacts)
    return found


def _chosen(ctx: Context, records: Mapping[IP, HostRecord]) -> dict[IP, SnmpAccess]:
    """The most precise entry of each device. There is no second one: a refusal is a result."""
    entries = [(network, access) for access in ctx.plan.snmp for network in access.networks]
    alive: set[IP] = {ip for ip, record in records.items() if record.state == "up"}
    # A protected switch can ignore every other method, so a device that an entry names is always questioned.
    alive |= {n[0] for n, _ in entries if n.num_addresses == 1 and n[0] in ctx.plan.targets}
    found: dict[IP, SnmpAccess] = {}
    for ip in sorted(alive, key=lambda i: (i.version, int(i))):
        matches = [(n.prefixlen, access) for n, access in entries if n.version == ip.version and ip in n]
        if matches and not ctx.is_local(ip):
            found[ip] = max(matches, key=lambda m: m[0])[1]
    return found


def _each(ctx: Line, readings: list[_Reading], keys: _Keys, work: _Work, workers: int,
          progress: Callable[[int, str], None]) -> None:
    """One thread, one loop and one engine for each device: the library ties an engine to its loop."""
    def one(reading: _Reading) -> None:
        async def session() -> None:
            async with _Agent(ctx, reading.ip, reading.access, keys[reading.access]) as agent:
                await work(agent, reading)

        def unusable(_loop: object, problem: dict[str, Any]) -> None:
            # A datagram that the library refuses, or that comes too late. The request waits for a better one.
            ctx.logger.debug("SNMP %s: %s", reading.ip, type(problem.get("exception")).__name__)

        # The default loop of Windows stops listening after the first error that the network sends back.
        with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
            runner.get_loop().set_exception_handler(unusable)
            runner.run(session())

    workers = min(workers, ctx.options.workers)
    for done, (reading, _, error) in enumerate(bounded_map(one, readings, workers, ctx.cancel, "RUX-snmp"), 1):
        progress(done, str(reading.ip))
        if error is None:
            continue
        if isinstance(error, TargetDenied):
            ctx.issues.denied(error)
            reading.denied = error
            continue
        if isinstance(error, OSError):
            error = _Failure("unsent", clean(error.strerror or type(error).__name__, 80))
        elif not isinstance(error, _Failure):
            error = _unexpected(ctx, reading.ip, error)
        if error.code == "rights" and reading.access.version == "3" and not reading.access.priv:
            error = _Failure("clear")
        if reading.walk:
            # The device was already read. A later failure does not remove what it said.
            known = error.code in _PARTIAL or error.code == "other"
            reading.partial[error.code if known else "stopped"] = error.detail
        else:
            reading.failure = error


def _unexpected(ctx: Line, ip: IP, error: Exception) -> _Failure:
    """The place is enough to find a defect. The text of the error could quote what was sent."""
    place = traceback.extract_tb(error.__traceback__)[-1]
    ctx.logger.warning("SNMP %s: %s in %s, line %s", ip, type(error).__name__, place.name, place.lineno)
    return _Failure("other", type(error).__name__)


async def _contact(agent: _Agent, reading: _Reading) -> None:
    reading.at = agent.ctx.now()
    await _scalars(agent, reading.walk)


async def _read(agent: _Agent, reading: _Reading, tables: Iterable[Sequence[str]] = TABLES) -> None:
    started, walk = time.monotonic(), reading.walk
    await _tables(agent, walk, tables)
    if not walk.unfinished and not any(walk.rows(columns[0]) for columns in tables):
        reading.partial["bare"] = ""
    if walk.rows("vtpVlanName") and not walk.rows("dot1qTpFdbPort") and (missing := await _by_vlan(agent, walk)):
        reading.partial["vlans"] = missing
    agent.ctx.logger.info("SNMP %s: %d rows in %.1f s", reading.ip, sum(map(len, walk.columns.values())),
                          time.monotonic() - started)


def _tell(ctx: Context, readings: list[_Reading]) -> None:
    """One notice for each access and each cause, with the devices concerned."""
    causes: dict[tuple[SnmpAccess, str, str], list[_Reading]] = defaultdict(list)
    for reading in readings:
        for code, detail in reading.causes.items():
            causes[reading.access, code, detail].append(reading)
    for (access, code, detail), concerned in causes.items():
        ctx.issues.note(f"snmp:{access.id}:{code}:{detail}", "SNMP access {name}, {addresses}: {problem}",
                        name=access.name, addresses=_listed(str(r.ip) for r in concerned),
                        problem=_sentence(access, code, detail))


def _sentence(access: SnmpAccess, code: str, detail: str) -> Message:
    text = _PROBLEMS.get(code) or _PARTIAL[code]
    values = {"detail": _listed(detail.split(", ")), "auth": access.auth, "priv": access.priv,
              "seconds": int(SECONDS), "size": BYTES >> 20}
    return Message.of(text, **{k: v for k, v in values.items() if f"{{{k}}}" in text})


def _listed(values: Iterable[str]) -> str:
    names = list(values)
    return ", ".join(names[:LISTED]) + (f" (+{len(names) - LISTED})" if len(names) > LISTED else "")


def _conclude(ctx: Context, records: Mapping[IP, HostRecord], readings: list[_Reading], chief: set[IP],
              found: Harvest) -> None:
    """Facts of each device, then what the devices know about each other."""
    equipment: list[Equipment] = []
    known = dict(records)
    for reading in readings:
        if not reading.walk:
            continue
        version = reading.access.version
        try:
            read = interpret(reading.walk, reading.ip, reading.at)
        except Exception as exc:
            # The tables come from the network: the ones of one device never stop the scan of the others.
            reading.failure = _unexpected(ctx, reading.ip, exc)
            continue
        if read.cut:
            reading.partial["cut"] = ", ".join(f"{name}: {limit}" for name, limit in sorted(read.cut.items()))
        if version == "2c":
            for record in (read.record, *read.neighbours):
                record.facts = [replace(f, score=min(f.score, SHARED)) for f in record.facts]
            read.links = [replace(x, score=min(x.score, SHARED)) for x in read.links]
        read.record.services.append(ServiceFact(
            "udp", reading.access.port, PortState.OPEN, "snmp", "probed", 100, reading.at, "udp-response", "snmp",
            extra=f"SNMPv{version}"))
        if reading.ip in known:
            known[reading.ip].merge(read.record)
        else:
            known[reading.ip] = read.record
            found.records.append(read.record)
        found.questioned.append(str(reading.ip))
        if reading.ip in chief:
            equipment.append(read)
            found.texts[f"snmp-{reading.ip}.txt"] = "\n".join(reading.walk.lines())
    for read in equipment:
        found.records += (fresh := spread(read, known, lambda ip: ip in ctx.plan.targets))
        known |= {r.ip: r for r in fresh if r.ip is not None}
        found.links += read.links
    beyond = {n for read in equipment for n in read.networks if not AddressSet.of(n) & ctx.scope.allowed}
    if beyond:
        ctx.issues.note("snmp:networks", "The equipment is connected to networks that are not in the perimeter: "
                        "{networks}. They were not scanned.", networks=_listed(sorted(map(str, beyond))))


# One device, at the request of the operator

@dataclass(frozen=True, slots=True)
class Trial:
    """What a device answered to an access. Nothing of it enters the inventory."""
    name: str
    description: str
    interfaces: int
    problem: Message | None          # why the device cannot be read, or what its account does not allow


def trial(line: Line, ws: Workspace, access: SnmpAccess, ip: IP, *, auth: str = "", priv: str = "",
          community: str = "") -> Trial:
    """Present an access to one of its devices, before or after it is recorded.

    A secret left empty is the recorded one. The guard of the line decides whether this address can be contacted.
    Its refusal is raised, whereas a refusal of the device is a result.
    """
    access = access.validated()
    if ip not in access.addresses:
        raise RuxError("{ip} is not one of the addresses of this SNMP access.", ip=ip)
    keys = _needed(ws, access, {"auth": auth, "priv": priv, "community": community})
    _library()
    reading = _Reading(ip, access)

    async def glance(agent: _Agent, reading: _Reading) -> None:
        await _contact(agent, reading)
        await _read(agent, reading, (TABLES[0][:1],))       # The names of the interfaces, which every agent has.
    _each(line, [reading], {access: keys}, glance, 1, lambda done, ip: None)
    line.cancel.check()
    if reading.denied is not None:
        raise reading.denied
    walk = reading.walk
    return Trial(walk.text("sysName"), walk.text("sysDescr"), len(walk.rows("ifDescr")),
                 next((_sentence(access, code, detail) for code, detail in reading.causes.items()), None))
