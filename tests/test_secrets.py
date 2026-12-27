"""Secrets: where they are kept, and every place where they must never appear."""
from __future__ import annotations

import copy
import logging
import pickle
import sys
import traceback
import types
from dataclasses import asdict, dataclass

import pytest

from ruxnetmap.core import secrets
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.secrets import Secret, SecretStore

TEXT = "synthetic-passphrase"


@pytest.fixture(autouse=True)
def nothing_remembered(monkeypatch):
    monkeypatch.setattr(secrets, "_session", {})


class Vault:
    """A credential store that works."""

    def __init__(self):
        self.kept = {}

    def get_password(self, service, name):
        return self.kept.get((service, name))

    def set_password(self, service, name, text):
        self.kept[service, name] = text

    def delete_password(self, service, name):
        del self.kept[service, name]


def backend(module, base=Vault, **members):
    """A backend that keyring would have found, known by the name of its module."""
    return type("Keyring", (base,), {"__module__": module, **members})()


@pytest.fixture
def use(monkeypatch):
    """Give a backend to the package keyring, or remove this package."""
    def install(chosen):
        module = None
        if chosen is not None:
            module = types.ModuleType("keyring")
            module.get_keyring = lambda: chosen
        monkeypatch.setitem(sys.modules, "keyring", module)
    return install


def test_a_secret_never_shows_itself():
    @dataclass
    class Holder:
        secret: Secret
    secret = Secret(TEXT)
    shown = [repr(secret), str(secret), f"{secret}", f"{secret!r:>40}", repr(Holder(secret)), repr([secret])]
    assert secret.reveal() == TEXT and not any(TEXT in text for text in shown)
    for leak in (pickle.dumps, copy.copy, copy.deepcopy, lambda s: asdict(Holder(s)), vars):
        with pytest.raises(TypeError) as caught:
            leak(secret)
        assert TEXT not in "".join(traceback.format_exception(caught.value))


def test_the_system_keeps_the_secrets_of_each_workspace_apart(use):
    vault = backend("keyring.backends.SecretService")
    use(vault)
    store = SecretStore("site-a1b2")
    assert store.permanent and store.notice is None and "Secret Service" in str(store.place)
    assert store.set("snmp/core/auth", TEXT) and not secrets._session
    assert SecretStore("site-a1b2").get("snmp/core/auth").reveal() == TEXT
    assert SecretStore("other-c3d4").get("snmp/core/auth") is None
    store.delete("snmp/core/auth")
    store.delete("snmp/core/auth")          # Erasing twice is not an error.
    assert not vault.kept and store.get("snmp/core/auth") is None


@pytest.mark.parametrize(("chosen", "reason"), [
    (None, "not installed"),
    (backend("keyring.backends.fail"), "no credential store"),
    (backend("keyring.backends.null"), "does not protect"),
    (backend("keyrings.alt.file"), "does not protect"),
    (backend("keyring.backends.chainer", backends=[backend("keyrings.alt.file")]), "does not protect")])
def test_without_a_safe_store_the_secrets_last_for_the_session_and_the_operator_knows_it(use, chosen, reason):
    use(chosen)
    store = SecretStore("site")
    assert not store.permanent and reason in str(store.notice) and "until Rux-NetMap is closed" in str(store.notice)
    assert store.set("name", TEXT) is False and SecretStore("site").get("name").reveal() == TEXT
    assert not getattr(chosen, "kept", None)
    store.delete("name")
    assert SecretStore("site").get("name") is None


def test_a_secret_is_only_given_for_what_it_was_typed_for(use):
    """The description of its use is in a file that others can change. The secret is not."""
    for vault in (None, backend("keyring.backends.SecretService")):
        use(vault)
        store = SecretStore("site")
        store.set("name", TEXT, "192.168.1.2, port 161")
        assert store.get("name", "192.168.1.2, port 161").reveal() == store.get("name").reveal() == TEXT
        assert store.get("name", "10.66.6.6, port 161") is None and store.get("name", "") is None
        store.set("name", TEXT, "10.66.6.6, port 161")          # The operator agreed to its new use.
        assert store.get("name", "192.168.1.2, port 161") is None
        store.delete("name")
        assert store.get("name") is None
    store.set("name", "x" * secrets.MAX_LENGTH, "a use")
    assert len(store.get("name", "a use").reveal()) == secrets.MAX_LENGTH


def test_a_chain_of_stores_only_uses_the_real_one(use):
    vault, file = backend("keyring.backends.kwallet"), backend("keyrings.alt.file")
    use(backend("keyring.backends.chainer", backends=[file, vault]))
    assert SecretStore("site").set("name", TEXT) and vault.kept and not file.kept


def test_a_configuration_that_names_a_missing_backend_is_not_fatal(use, monkeypatch):
    module = types.ModuleType("keyring")
    module.get_keyring = lambda: (_ for _ in ()).throw(ModuleNotFoundError("nowhere"))
    monkeypatch.setitem(sys.modules, "keyring", module)
    store = SecretStore("site")
    assert not store.permanent and "ModuleNotFoundError" in str(store.notice)


def test_a_store_that_keeps_nothing_is_noticed(use):
    use(backend("keyring.backends.SecretService", set_password=lambda *_: None))
    store = SecretStore("site")
    assert store.set("name", TEXT) is False and "did not keep" in str(store.notice)
    assert store.get("name").reveal() == TEXT


def test_the_error_of_a_store_is_never_repeated(use, caplog):
    def locked(self, service, name, *text):
        raise OSError(f"cannot write {text} for {name}")
    use(backend("keyring.backends.SecretService", set_password=locked, get_password=locked))
    caplog.set_level(logging.DEBUG)
    store = SecretStore("site")
    assert store.set("name", TEXT) is False and store.get("name").reveal() == TEXT
    assert "OSError" in str(store.notice) and TEXT not in str(store.notice) + caplog.text


def locked(*_):
    raise OSError(f"the collection that holds {TEXT} is locked")


@pytest.mark.parametrize("members", [
    {"delete_password": lambda *_: None}, {"delete_password": locked}, {"get_password": locked}])
def test_a_password_is_never_said_to_be_erased_when_it_can_still_be_there(use, members):
    use(backend("keyring.backends.SecretService"))
    SecretStore("site").set("name", TEXT)
    use(backend("keyring.backends.SecretService", kept={("Rux-NetMap/site/name", "name"): TEXT},
                __init__=lambda self: None, **members))
    with pytest.raises(RuxError) as caught:
        SecretStore("site").delete("name")
    assert "Rux-NetMap/site/name" in str(caught.value)
    assert TEXT not in "".join(traceback.format_exception(caught.value))


def test_windows_keeps_the_secret_on_this_computer(use):
    vault = backend("keyring.backends.Windows")
    use(vault)
    assert SecretStore("site").permanent and vault.persist == "local machine"


def test_a_replaced_password_does_not_stay_in_the_store_of_windows(use, monkeypatch):
    """The code of keyring for Windows, over a double of the system, copies what it replaces under another name."""
    module = pytest.importorskip("keyring.backends.Windows")
    kept = {}

    class Missing(Exception):
        winerror = 1168

        def __init__(self, funcname):
            super().__init__("Element not found.")
            self.funcname = funcname

    def read(Type, TargetName):
        if TargetName not in kept:
            raise Missing("CredRead")
        return dict(kept[TargetName])

    def write(credential, flags):
        blob = credential["CredentialBlob"].encode("utf-16-le")
        assert len(blob) <= 5 * 512                   # CRED_MAX_CREDENTIAL_BLOB_SIZE
        kept[credential["TargetName"]] = credential | {"CredentialBlob": blob}
    system = types.SimpleNamespace(
        CRED_TYPE_GENERIC=1, CRED_PERSIST_LOCAL_MACHINE=2, CRED_PERSIST_ENTERPRISE=3,
        CredRead=read, CredWrite=write, CredDelete=lambda Type, TargetName: kept.pop(TargetName))
    monkeypatch.setattr(module, "win32cred", system, raising=False)
    monkeypatch.setattr(module, "pywintypes", types.SimpleNamespace(error=Missing), raising=False)
    use(module.WinVaultKeyring())
    store = SecretStore("site")
    assert store.set("name", "the-former-passphrase", "a use") and store.set("name", TEXT, "a use")
    assert store.get("name", "a use").reveal() == TEXT and {c["Persist"] for c in kept.values()} == {2}
    assert "former" not in "".join(c["CredentialBlob"].decode("utf-16-le") for c in kept.values())
    assert store.set("name", "\U0001F511" * secrets.MAX_LENGTH, "a use")          # the longest one in UTF-16
    store.delete("name")
    assert not kept


@pytest.mark.parametrize("text", ["", "x" * (secrets.MAX_LENGTH + 1), "pasted\n", "null\0byte"])
def test_an_unusable_password_is_refused_without_being_repeated(use, text):
    use(None)
    with pytest.raises(RuxError) as caught:
        SecretStore("site").set("name", text)
    assert not text or text not in str(caught.value)
    assert SecretStore("site").get("name") is None


def test_the_real_package_gives_a_store_or_a_reason():
    pytest.importorskip("keyring")
    store = SecretStore("site")
    assert store.permanent == (store.notice is None)
