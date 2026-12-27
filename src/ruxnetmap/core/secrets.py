"""Secrets of a workspace: in the credential store of the system, or in memory until the program stops.

They never reach the database, a log, an export, a command line or the text of an error. The store of the system is
reached through the optional package keyring, and only when it really protects what it keeps: a backend that writes
a file, or that keeps nothing without saying so, is refused.

Each secret is kept with a digest of what it was typed for. The access that needs it is described in a database that
somebody else can change or send: the secret is then not given, even under the right name.
"""
from __future__ import annotations

import hashlib
import threading
from typing import Any, NoReturn

from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_, Message

SERVICE = "Rux-NetMap"
MAX_LENGTH, DIGEST = 512, 32            # characters. The store of Windows accepts 2 560 bytes for both

# Backends that hand the secret over to the system. Any other one is refused, whatever it claims.
_STORES = {
    "keyring.backends.Windows": N_("Windows Credential Manager"),
    "keyring.backends.macOS": N_("macOS Keychain"),
    "keyring.backends.SecretService": N_("Secret Service of the desktop"),
    "keyring.backends.libsecret": N_("Secret Service of the desktop"),
    "keyring.backends.kwallet": N_("KDE Wallet"),
}
# Shared by the whole process: the page that asks for a password is not the task that uses it.
_session: dict[tuple[str, str], Secret] = {}
_lock = threading.Lock()


class Secret:
    """A text that never shows itself. Only reveal() gives it, to the library that needs it."""

    __slots__ = ("_text",)

    def __init__(self, text: str):
        self._text = text

    def reveal(self) -> str:
        return self._text

    def __repr__(self) -> str:
        return "Secret(hidden)"

    def __reduce_ex__(self, protocol: Any) -> NoReturn:
        raise TypeError("A secret is neither copied nor written to a file.")


class SecretStore:
    """The secrets of one workspace. `notice` tells the operator why the system does not keep them."""

    def __init__(self, workspace_id: str):
        self.workspace = workspace_id
        self.notice: Message | None = None
        self._backend: Any = None
        self.place = Message(N_("Memory of this session"))
        try:
            self._backend, self.place = _system()
        except RuxError as exc:
            self.notice = Message.of("The passwords stay in memory until Rux-NetMap is closed: {reason}",
                                     reason=exc.message)

    @property
    def permanent(self) -> bool:
        return self._backend is not None

    def get(self, name: str, use: str | None = None) -> Secret | None:
        """The secret, or nothing when `use` is not the one for which it was typed."""
        with _lock:
            known = _session.get((self.workspace, name))
        kept = known.reveal() if known is not None else ""
        if not kept and self._backend is not None:
            kept = self._ask("get_password", name) or ""
        digest, text = kept[:DIGEST], kept[DIGEST:]
        return Secret(text) if text and (use is None or digest == _digest(use)) else None

    def set(self, name: str, text: str, use: str = "") -> bool:
        """Keep a secret. Returns True when the system keeps it, and False when it only lasts for this session."""
        check(text)
        text = _digest(use) + text
        if self._backend is not None:
            self._erased(name)              # Windows would keep the former one under another name.
            self._ask("set_password", name, text)
            # Some stores accept everything and keep nothing, or cut a long text.
            if self._ask("get_password", name) == text:
                with _lock:
                    _session.pop((self.workspace, name), None)
                return True
            self.notice = self.notice or Message.of("{store} did not keep the password. It stays in memory until "
                                                    "Rux-NetMap is closed.", store=self.place)
        with _lock:
            _session[self.workspace, name] = Secret(text)
        return False

    def delete(self, name: str) -> None:
        with _lock:
            _session.pop((self.workspace, name), None)
        if self._backend is not None and not self._erased(name):
            raise RuxError("{store} did not confirm that the password is erased. Try again, or erase it by hand: "
                           "{name}.", store=self.place, name=self._service(name))

    def _erased(self, name: str) -> bool:
        service = self._service(name)
        try:
            if self._backend.get_password(service, name) is not None:
                self._backend.delete_password(service, name)
            return self._backend.get_password(service, name) is None
        except Exception:              # Whatever the system says, the password can still be there.
            return False

    def _service(self, name: str) -> str:
        # One service per secret: Windows moves the entries that share one.
        return f"{SERVICE}/{self.workspace}/{name}"

    def _ask(self, method: str, name: str, *text: str) -> str | None:
        try:
            return getattr(self._backend, method)(self._service(name), name, *text)
        except Exception as exc:       # Each system raises its own classes, without a common ancestor.
            # The text of the error is not repeated: nothing proves that it does not quote what was sent.
            self.notice = Message.of("{store} does not answer ({error}). What is entered now stays in memory until "
                                     "Rux-NetMap is closed.", store=self.place, error=type(exc).__name__)
            return None


def check(text: str) -> None:
    """Raise when no store can keep this password. The password is not repeated."""
    if not text:
        raise RuxError("A password cannot be empty.")
    if len(text) > MAX_LENGTH:
        raise RuxError("A password has at most {limit} characters.", limit=MAX_LENGTH)
    if not text.isprintable():
        raise RuxError("This password contains a line break or another invisible character. Type it again.")


def _digest(use: str) -> str:
    return hashlib.sha256(use.encode()).hexdigest()[:DIGEST]


def _system() -> tuple[Any, Message]:
    """The credential store of the system and its name. Raises when there is none, or when it protects nothing."""
    try:
        import keyring
    except ImportError:
        raise RuxError('the optional package keyring is not installed (extra "snmp").') from None
    try:
        chosen = keyring.get_keyring()
        # The chain would also write in the files that it knows. Its first real store is used alone.
        found = [b for b in (chosen, *getattr(chosen, "backends", ())) if type(b).__module__ in _STORES]
    except Exception as exc:           # A configuration that names a missing backend raises anything.
        raise RuxError("the credential store of the system cannot be used ({error}).",
                       error=type(exc).__name__) from None
    if not found:
        if type(chosen).__module__ == "keyring.backends.fail":
            raise RuxError("this session offers no credential store.")
        raise RuxError('"{name}" does not protect what it keeps, so it is not used.',
                       name=f"{type(chosen).__module__}.{type(chosen).__name__}")
    store: Any = found[0]
    if type(store).__module__ == "keyring.backends.Windows":
        store.persist = "local machine"        # By default, the secret follows the user to other computers.
    return store, Message(_STORES[type(store).__module__])
