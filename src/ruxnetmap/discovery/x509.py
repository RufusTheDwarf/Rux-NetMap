"""Read the fields of an X.509 certificate that matter for an inventory.

The standard library only decodes certificates it can verify, which excludes most of
the ones found on a private network. This reader extracts facts and verifies nothing.
"""
from __future__ import annotations

import hashlib
from collections.abc import Iterator
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

from ruxnetmap.core.text import clean, iso

MAX_SIZE = 1 << 16
_NAMES = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
          "1.2.840.113549.1.9.1": "emailAddress", "2.5.4.5": "serialNumber",
          "0.9.2342.19200300.100.1.25": "DC"}
_SIGNATURES = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption", "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "rsassaPss", "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption", "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "ed25519", "1.3.101.113": "ed448", "1.2.840.10040.4.3": "dsa-with-SHA1",
}
_CURVES = {"1.2.840.10045.3.1.7": ("P-256", 256), "1.3.132.0.34": ("P-384", 384), "1.3.132.0.35": ("P-521", 521),
           "1.3.132.0.10": ("secp256k1", 256), "1.3.132.0.33": ("P-224", 224), "1.3.132.0.31": ("P-192", 192)}


class CertificateError(ValueError):
    """The data is not a readable certificate."""


def _node(data: bytes, offset: int, end: int) -> tuple[int, int, int]:
    """Tag, start and end of the content at `offset`."""
    if offset + 2 > end:
        raise CertificateError("Truncated structure.")
    tag, size = data[offset], data[offset + 1]
    start = offset + 2
    if tag & 0x1F == 0x1F:
        raise CertificateError("Unsupported tag.")
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4 or start + count > end:
            raise CertificateError("Invalid length.")
        size = int.from_bytes(data[start:start + count], "big")
        start += count
    if start + size > end:
        raise CertificateError("Truncated structure.")
    return tag, start, start + size


def _children(data: bytes, start: int, end: int) -> Iterator[tuple[int, int, int]]:
    while start < end:
        tag, a, b = _node(data, start, end)
        yield tag, a, b
        start = b


def _oid(raw: bytes) -> str:
    if not raw:
        raise CertificateError("Empty object identifier.")
    parts, value = [], 0
    for byte in raw:
        value = value << 7 | byte & 0x7F
        if value >> 64:
            raise CertificateError("Invalid object identifier.")
        if not byte & 0x80:
            parts.append(value)
            value = 0
    first = min(parts[0] // 40, 2)
    return ".".join(map(str, (first, parts[0] - 40 * first, *parts[1:])))


def _text(tag: int, raw: bytes) -> str:
    if tag == 0x1E:
        return clean(raw.decode("utf-16-be", "replace"), 200)
    if tag == 0x1C:
        return clean(raw.decode("utf-32-be", "replace"), 200)
    try:
        return clean(raw.decode("utf-8"), 200)
    except UnicodeDecodeError:
        return clean(raw.decode("latin-1"), 200)


def _name(data: bytes, start: int, end: int) -> list[tuple[str, str]]:
    out = []
    for _, a, b in _children(data, start, end):
        for _, x, y in _children(data, a, b):
            (_, i, j), (tag, k, m) = list(_children(data, x, y))[:2]
            identifier = _oid(data[i:j])
            out.append((_NAMES.get(identifier, identifier), _text(tag, data[k:m])))
    return out


def _time(tag: int, raw: bytes) -> datetime:
    text = raw.decode("ascii", "replace")
    if tag == 0x17:   # UTCTime: two digits, 50 and above belong to the previous century.
        text = ("19" if text[:2] >= "50" else "20") + text
    try:
        return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise CertificateError("Invalid date.") from exc


def _key(data: bytes, start: int, end: int) -> tuple[str, int]:
    (_, a, b), (_, x, y) = list(_children(data, start, end))[:2]
    algorithm = list(_children(data, a, b))
    identifier = _oid(data[algorithm[0][1]:algorithm[0][2]])
    if identifier == "1.2.840.113549.1.1.1":
        _, i, j = _node(data, x + 1, y)
        _, k, m = _node(data, i, j)
        return "RSA", int.from_bytes(data[k:m], "big").bit_length()
    if identifier == "1.2.840.10045.2.1":
        curve = _CURVES.get(_oid(data[algorithm[1][1]:algorithm[1][2]])) if len(algorithm) > 1 else None
        return (f"EC {curve[0]}", curve[1]) if curve else ("EC", 0)
    if identifier == "1.3.101.112":
        return "Ed25519", 256
    if identifier == "1.2.840.10040.4.1":
        return "DSA", 0
    return identifier, 0


def _extensions(data: bytes, start: int, end: int) -> tuple[list[str], bool]:
    names: list[str] = []
    authority = False
    _, a, b = _node(data, start, end)
    for _, x, y in _children(data, a, b):
        parts = list(_children(data, x, y))
        identifier = _oid(data[parts[0][1]:parts[0][2]])
        value = parts[-1]
        if identifier == "2.5.29.17":
            _, i, j = _node(data, value[1], value[2])
            for tag, k, m in _children(data, i, j):
                raw = data[k:m]
                if tag == 0x82:
                    names.append(clean(raw, 253))
                elif tag == 0x87 and len(raw) in (4, 16):
                    names.append(str(ip_address(raw)))
        elif identifier == "2.5.29.19":
            _, i, j = _node(data, value[1], value[2])
            authority = any(tag == 1 and data[k:m] != b"\0" for tag, k, m in _children(data, i, j))
    return names[:200], authority


def covers(certificate: dict[str, Any], name: str) -> bool:
    """Whether the certificate was issued for this name. A wildcard replaces one label only."""
    wanted = name.rstrip(".").casefold()
    listed = certificate.get("names") or [certificate.get("common_name")]
    names = {str(n).rstrip(".").casefold() for n in listed if n}
    return wanted in names or ("." in wanted and f"*.{wanted.partition('.')[2]}" in names)


def describe(der: bytes) -> dict[str, Any]:
    """Facts written in the certificate, with its SHA-256 fingerprint."""
    if len(der) > MAX_SIZE:
        raise CertificateError("Certificate larger than the accepted limit.")
    try:
        _, start, end = _node(der, 0, len(der))
        (_, a, b), (_, sig, sig_end), *_ = list(_children(der, start, end))
        parts = list(_children(der, a, b))
        if parts and parts[0][0] == 0xA0:
            parts = parts[1:]
        serial, _, issuer, validity, subject, key = parts[:6]
        dates = [_time(tag, der[i:j]) for tag, i, j in _children(der, validity[1], validity[2])]
        names: list[str] = []
        authority = False
        for tag, i, j in parts[6:]:
            if tag == 0xA3:
                names, authority = _extensions(der, i, j)
        subject_name = _name(der, subject[1], subject[2])
        issuer_name = _name(der, issuer[1], issuer[2])
        algorithm = _node(der, sig, sig_end)
        identifier = _oid(der[algorithm[1]:algorithm[2]])
        kind, bits = _key(der, key[1], key[2])
        return {
            "subject": ", ".join(f"{k}={v}" for k, v in subject_name),
            "issuer": ", ".join(f"{k}={v}" for k, v in issuer_name),
            "common_name": next((v for k, v in subject_name if k == "CN"), ""),
            "names": names, "serial": der[serial[1]:serial[2]].lstrip(b"\0").hex(),
            "not_before": iso(dates[0]), "not_after": iso(dates[1]),
            "key": kind, "bits": bits, "signature": _SIGNATURES.get(identifier, identifier),
            "self_signed": der[subject[1]:subject[2]] == der[issuer[1]:issuer[2]], "authority": authority,
            "sha256": hashlib.sha256(der).hexdigest(),
        }
    except (IndexError, ValueError, OverflowError) as exc:
        if isinstance(exc, CertificateError):
            raise
        raise CertificateError("Unreadable certificate.") from exc
