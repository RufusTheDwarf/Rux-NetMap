"""Import public vulnerability data, from a file or from its publisher.

Only whole public files are downloaded, on request. No product, version or address of the
inventory leaves the computer.
"""
from __future__ import annotations

import bz2
import csv
import gzip
import hashlib
import io
import json
import lzma
import re
import ssl
import tempfile
import urllib.error
import urllib.request
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from functools import cmp_to_key, partial
from pathlib import Path
from typing import IO, Any
from urllib.parse import urlsplit

from ruxnetmap import config
from ruxnetmap.core.errors import ImportRejected, RuxError, ToolError
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import clean, iso, parse_iso, utc_now
from ruxnetmap.core.versions import compare
from ruxnetmap.vuln.cpe import Cpe, endless, parse
from ruxnetmap.vuln.database import VulnDB

Progress = Callable[[Message, float], None]

_HOSTS = frozenset({
    "nvd.nist.gov", "www.cisa.gov", "epss.empiricalsecurity.com", "osv-vulnerabilities.storage.googleapis.com",
    "raw.githubusercontent.com", "github.com", "objects.githubusercontent.com",
    "release-assets.githubusercontent.com"})
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}")
_CHUNK = 1 << 20
_BATCH = 2_000
_VERSIONS = 1_000        # for one product and one CVE. Cisco names up to 943 versions of IOS one by one
FIRST_YEAR = 2002        # the file of this year also holds everything older


@dataclass(frozen=True, slots=True)
class Source:
    name: str
    title: str
    url: str
    mirror: str = ""
    size: str = ""          # order of magnitude of the download
    optional: bool = False
    older: tuple[tuple[str, str], ...] = ()      # what the publisher puts in this file and its mirror in others


def sources(first_year: int = FIRST_YEAR, today: date | None = None) -> list[Source]:
    """What can be downloaded, in the order in which it must be imported."""
    last = (today or datetime.now(UTC).date()).year
    nvd = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
    copy = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-{}.json.xz"
    found = [Source(f"nvd-{y}", f"NVD {y}", nvd.format(y), copy.format(y), "2 to 25 MB")
             for y in range(max(first_year, FIRST_YEAR), last + 1)]
    if first_year <= FIRST_YEAR:
        found[0] = replace(found[0], title=N_("NVD, 2002 and before"),
                           older=tuple((f"nvd-{y}", copy.format(y)) for y in range(1999, FIRST_YEAR)))
    found.append(Source("nvd-modified", N_("NVD, changes of the last eight days"), nvd.format("modified"),
                        copy.format("Modified"), "2 MB"))
    kev = "known_exploited_vulnerabilities.json"
    found += [
        Source("kev", N_("CISA, known exploited vulnerabilities"),
               f"https://www.cisa.gov/sites/default/files/feeds/{kev}",
               f"https://raw.githubusercontent.com/cisagov/kev-data/develop/{kev}", "2 MB"),
        Source("epss", N_("FIRST, probability of exploitation (EPSS)"),
               "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", "", "2 MB"),
        Source("debian", N_("Debian packages, corrected versions (OSV)"),
               "https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip", "", "95 MB", True),
        Source("ubuntu", N_("Ubuntu packages, corrected versions (OSV)"),
               "https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip", "", "1 GB", True)]
    return found


# Download

class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _allowed(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _allowed(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in _HOSTS or parts.port not in (None, 443):
        raise ToolError("{host} is not a known publisher of vulnerability data.", host=clean(parts.hostname, 80))


def download(url: str, destination: Path, *, etag: str = "", cancel: Cancel | None = None,
             progress: Callable[[float], None] = lambda done: None, limit: int = 2 << 30) -> str | None:
    """Fetch a public file. Returns its version tag, or None when it did not change."""
    _allowed(url)
    request = urllib.request.Request(url, headers={"User-Agent": f"{config.APP}/{config.VERSION}"})  # noqa: S310
    if etag:
        request.add_header("If-None-Match", etag)
    opener = urllib.request.build_opener(
        _Redirects, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(request, timeout=30) as answer, destination.open("wb") as target:
            total, done = int(answer.headers.get("Content-Length") or 0), 0
            if total > limit:
                raise ToolError("{url} is larger than expected.", url=url)
            while chunk := answer.read(_CHUNK):
                if cancel:
                    cancel.check()
                done += len(chunk)
                if done > limit:
                    raise ToolError("{url} is larger than expected.", url=url)
                target.write(chunk)
                progress(done / total if total else 0.0)
            if total and done != total:
                raise ToolError("The download of {url} was interrupted.", url=url)
            return answer.headers.get("ETag", "")
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return None
        raise ToolError("{url} answered {code}.", url=url, code=exc.code) from exc
    except (OSError, urllib.error.URLError) as exc:
        reason = getattr(exc, "reason", None) or exc
        raise ToolError("{url} could not be reached: {reason}.", url=url, reason=clean(reason, 200)) from exc


def update(vulns: VulnDB, chosen: Iterable[Source], *, mirror: bool = False, cancel: Cancel | None = None,
           progress: Progress = lambda text, part: None) -> list[tuple[Source, int | None, str]]:
    """Download and import each source. One failure does not prevent the others."""
    def fetch(name: str, title: str, url: str) -> int:
        if cancel:
            cancel.check()
        row = vulns.db.row("SELECT etag, source FROM feeds WHERE name = ?", (name,))
        with tempfile.TemporaryDirectory(prefix="rux-", dir=vulns.path.parent) as folder:
            file = Path(folder) / urlsplit(url).path.rpartition("/")[2]
            tag = download(url, file, etag=row["etag"] if row and row["source"] == url else "", cancel=cancel,
                           progress=partial(progress, Message.of("Downloading {name}", name=title)))
            return 0 if tag is None else import_file(vulns, file, name=name, origin=url, etag=tag, cancel=cancel,
                                                     progress=progress)
    results: list[tuple[Source, int | None, str]] = []
    for source in chosen:
        files = ((source.name, source.mirror), *source.older) if mirror and source.mirror else (
            (source.name, source.url),)
        try:
            results.append((source, sum(fetch(name, source.title, url) for name, url in files), ""))
        except RuxError as exc:
            if cancel and cancel.is_set():
                raise
            results.append((source, None, str(exc)))
    return results


CHANGES_DAYS = 7       # the list of recent changes covers eight days, one is kept as a margin


def refresh(vulns: VulnDB, now: datetime | None = None) -> list[Source]:
    """What brings an existing copy up to date. After a week without update, every year is needed again."""
    known = {f.name: f for f in vulns.feeds()}
    dates = [f.imported for f in known.values() if f.name.startswith("nvd-")]
    age = ((now or datetime.now(UTC)) - parse_iso(max(dates))).days if dates else CHANGES_DAYS + 1

    def needed(source: Source) -> bool:
        if source.name == "nvd-modified":
            return age <= CHANGES_DAYS
        if source.name.startswith("nvd-"):
            return age > CHANGES_DAYS or source.name not in known
        return not source.optional or source.name in known
    return [s for s in sources() if needed(s)]


# Import

def import_file(vulns: VulnDB, path: Path, *, name: str = "", origin: str = "", etag: str = "",
                cancel: Cancel | None = None, progress: Progress = lambda text, part: None) -> int:
    """Recognise a file by its content, then import it in one transaction."""
    try:
        with path.open("rb") as raw:
            digest = hashlib.file_digest(raw, "sha256").hexdigest()
        work = _Work(vulns, path, name, origin or path.name, etag, digest, cancel, progress)
        if zipfile.is_zipfile(path):
            return _import_osv(work)
        with _text(path) as (stream, position):
            work.position = position
            head = stream.read(4096)
            if '"catalogVersion"' in head and '"vulnerabilities"' in head:
                return _import_kev(work, head + stream.read(config.MAX_IMPORT_BYTES))
            if head.startswith(("#model_version", "cve,epss")):
                return _import_epss(work, head, stream)
            if '"NVD_CVE"' in head or '"cve_items"' in head or '"vulnerabilities"' in head:
                return _import_nvd(work, head, stream)
    except (OSError, EOFError, zlib.error, lzma.LZMAError, zipfile.BadZipFile, UnicodeDecodeError) as exc:
        raise ImportRejected("{name} is damaged or incomplete.", name=path.name) from exc
    raise ImportRejected("{name} is not a known vulnerability feed. Accepted: NVD JSON 2.0, CISA KEV, EPSS and "
                         "OSV archives.", name=path.name)


@dataclass(slots=True)
class _Work:
    vulns: VulnDB
    path: Path
    name: str
    origin: str
    etag: str
    digest: str
    cancel: Cancel | None
    progress: Progress
    position: Callable[[], float] = lambda: 0.0

    def step(self, title: str = N_("Importing {name}")) -> None:
        if self.cancel:
            self.cancel.check()
        self.progress(Message.of(title, name=self.name or self.path.name), self.position())

    def record(self, db, name: str, kind: str, published: str, count: int) -> None:
        db.execute("INSERT INTO feeds (name, kind, published, imported, source, etag, sha256, records) "
                   "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET "
                   "published = excluded.published, imported = excluded.imported, "
                   "source = excluded.source, etag = excluded.etag, "
                   "sha256 = excluded.sha256, records = excluded.records",
                   (name, kind, published, utc_now(), self.origin, self.etag, self.digest, count))


class _Limited(io.RawIOBase):
    """Decompressed bytes, up to a limit."""

    def __init__(self, stream: IO[bytes], limit: int):
        self._stream, self._left = stream, limit

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        data = self._stream.read(len(buffer))
        self._left -= len(data)
        if self._left < 0:
            raise ImportRejected("The file is too large once decompressed.")
        buffer[:len(data)] = data
        return len(data)


@contextmanager
def _text(path: Path) -> Iterator[tuple[IO[str], Callable[[], float]]]:
    size = max(path.stat().st_size, 1)
    with path.open("rb") as raw:
        magic = raw.read(6)
        raw.seek(0)
        opened: Any = raw
        if magic.startswith(b"\x1f\x8b"):
            opened = gzip.GzipFile(fileobj=raw)
        elif magic.startswith((b"\xfd7zXZ", b"BZh")):
            opened = (lzma.LZMAFile if magic[0] == 0xFD else bz2.BZ2File)(raw)
        limited = io.BufferedReader(_Limited(opened, config.MAX_FEED_BYTES), _CHUNK)
        yield io.TextIOWrapper(limited, "utf-8-sig", newline=""), lambda: raw.tell() / size


# NVD

def items(head: str, stream: IO[str]) -> Iterator[dict[str, Any]]:
    """Read the records of a JSON file one at a time, without loading the whole file."""
    start = re.search(r'"(?:vulnerabilities|cve_items)"\s*:\s*\[', head)
    if start is None:
        raise ImportRejected("The list of vulnerabilities was not found in this file.")
    decoder = json.JSONDecoder()
    buffer, at = head, start.end()
    separator = re.compile(r"[\s,]*")
    while True:
        at = separator.match(buffer, at).end()  # type: ignore[union-attr]
        if at < len(buffer) and buffer[at] == "]":
            return
        try:
            item, at = decoder.raw_decode(buffer, at)
        except ValueError:
            more = stream.read(_CHUNK)
            if not more or len(buffer) - at > 64 * _CHUNK:
                raise ImportRejected("The file ends in the middle of a record.") from None
            buffer, at = buffer[at:] + more, 0
            continue
        if isinstance(item, dict):
            yield item


def _import_nvd(work: _Work, head: str, stream: IO[str]) -> int:
    stamp = re.search(r'"timestamp"\s*:\s*"([^"]{10,40})"', head)
    published = _date(stamp[1]) if stamp else ""
    if not work.name:
        year = re.search(r"CVE-(\d{4})|2\.0-(\w+)\.", work.path.name)
        work.name = f"nvd-{(year[1] or year[2]).lower()}" if year else f"nvd-{work.path.stem.lower()[:40]}"
    count, latest = 0, ""
    with work.vulns.db.transaction() as db:
        known = {(r[1], r[2], r[3]): r[0] for r in db.execute("SELECT id, part, vendor, product FROM products")}
        for item in items(head, stream):
            found = item.get("cve", item)
            cve_id = found.get("id", "")
            if not isinstance(cve_id, str) or not _CVE.fullmatch(cve_id):
                continue
            count += 1
            if count % _BATCH == 1:
                work.step()
            if found.get("vulnStatus") == "Rejected":
                db.execute("DELETE FROM cves WHERE id = ?", (cve_id,))
                continue
            row, affected = _cve(found)
            latest = max(latest, row[2])
            # A yearly file older than the last changes must not undo them.
            db.execute(
                "INSERT INTO cves (id, published, modified, state, summary, score, cvss, vector, refs) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET modified = excluded.modified, "
                "state = excluded.state, summary = excluded.summary, score = excluded.score, cvss = excluded.cvss, "
                "vector = excluded.vector, refs = excluded.refs WHERE excluded.modified >= cves.modified", row)
            if db.execute("SELECT modified FROM cves WHERE id = ?", (cve_id,)).fetchone()[0] != row[2]:
                continue
            db.execute("DELETE FROM affected WHERE cve_id = ?", (cve_id,))
            for (name, origin, condition), versions in affected.items():
                if (product := known.get(name)) is None:
                    product = known[name] = db.execute("INSERT INTO products (part, vendor, product) "
                                                       "VALUES (?, ?, ?)", name).lastrowid
                db.execute("INSERT OR REPLACE INTO affected VALUES (?, ?, ?, ?, ?)",
                           (product, cve_id, origin, condition, json.dumps(versions, separators=(",", ":"))))
        if not count:
            raise ImportRejected("The file contains no vulnerability.")
        work.record(db, work.name, "nvd", published or latest, count)
    return count


def _date(text: Any) -> str:
    try:
        found = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return ""
    return iso(found if found.tzinfo else found.replace(tzinfo=UTC))


def _list(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


_METRICS = ("cvssMetricV2", "cvssMetricV30", "cvssMetricV31", "cvssMetricV40")
_TAGS = {"Vendor Advisory": 0, "Patch": 1, "Mitigation": 2, "Release Notes": 3, "Third Party Advisory": 4}


def _cve(found: dict[str, Any]) -> tuple[tuple, dict[tuple, list[list[str]]]]:
    summary = next((d.get("value") for d in _list(found.get("descriptions")) if d.get("lang") == "en"), "")
    best: tuple[float | None, str, str] = (None, "", "")
    rank = (-1, -1)
    metrics = found.get("metrics") if isinstance(found.get("metrics"), dict) else {}
    for i, key in enumerate(_METRICS):
        for metric in _list(metrics.get(key)):  # type: ignore[union-attr]
            data = metric.get("cvssData") or {}
            # The analysis of the NVD first, then the most recent scoring system.
            order = (metric.get("type") == "Primary", i)
            if order > rank and isinstance(data.get("baseScore"), int | float):
                rank = order
                best = (float(data["baseScore"]), clean(data.get("version"), 8),
                        clean(data.get("vectorString"), 200))
    references = []
    for reference in _list(found.get("references")):
        tag = min((str(v) for v in reference.get("tags") or ["-"]), key=lambda v: _TAGS.get(v, 9))
        url = clean(reference.get("url"), 400)
        if url.startswith(("https://", "http://")):
            references.append((_TAGS.get(tag, 9), url, clean(tag, 40)))
    links = [[url, tag] for _, url, tag in sorted(references)[:4]]
    row = (found["id"], _date(found.get("published")), _date(found.get("lastModified")),
           clean(found.get("vulnStatus"), 40), clean(summary, 800), *best, json.dumps(links))
    affected: dict[tuple, list[list[str]]] = {}
    for configuration in _list(found.get("configurations")):
        nodes = _list(configuration.get("nodes"))
        groups = [[(c, m) for m in _list(n.get("cpeMatch")) if (c := parse(str(m.get("criteria"))))] for n in nodes]
        together = configuration.get("operator") == "AND"
        for i, group in enumerate(groups):
            partners = [c for j, other in enumerate(groups) if j != i for c, _ in other] if together else []
            for cpe, criterion in group:
                if criterion.get("vulnerable") is True:
                    entries = affected.setdefault((cpe.name, "nvd", _condition(cpe, partners)), [])
                    if (entry := _versions(cpe, criterion)) not in entries:
                        entries.append(entry)
    if not affected:
        _publisher(found, affected)
    return row, affected


def _condition(cpe: Cpe, partners: list[Cpe]) -> str:
    """What must be present beside the product, except the hardware on which a firmware runs."""
    base = cpe.product.removesuffix("_firmware")
    if any(p.part == "h" and p.product == base for p in partners):
        partners = []
    names = list(dict.fromkeys(f"{p.vendor} {p.product}".replace("_", " ") for p in partners))
    if cpe.target:
        names.insert(0, cpe.target.replace("_", " "))
    return clean(", ".join(names[:4]) + (", ..." if len(names) > 4 else ""), 200)


def _versions(cpe: Cpe, criterion: dict[str, Any]) -> list[str]:
    def bound(name: str) -> str:
        return clean(criterion.get(name), 60).lower()
    start, after = bound("versionStartIncluding"), bound("versionStartExcluding")
    last, before = bound("versionEndIncluding"), bound("versionEndExcluding")
    if start or after or last or before:
        return [start or after, "" if start else "open", last or before, "" if last else "open"]
    if cpe.version and cpe.version != "-":
        return ["=", cpe.version, cpe.update]
    return ["*"]


def _publisher(found: dict[str, Any], affected: dict[tuple, list[list[str]]]) -> None:
    """Data given by the publisher of the CVE, used when the NVD has not analysed it."""
    for block in _list(found.get("affected")):
        for product in _list(block.get("affectedData")):
            names = {c.name for text in product.get("cpes") or [] if (c := parse(str(text)))}
            if not names:
                vendor, title = (re.sub(r"[^a-z0-9.+-]+", "_", clean(product.get(k), 80).lower()).strip("_")
                                 for k in ("vendor", "product"))
                if not vendor or not title or vendor in ("n_a", "unknown"):
                    continue
                names = {("a", vendor, title)}
            for version in _list(product.get("versions")):
                for entry in _published(version):
                    for name in names:
                        entries = affected.setdefault((name, "cna", ""), [])
                        if entry not in entries and len(entries) < _VERSIONS:
                            entries.append(entry)


def _published(version: dict[str, Any]) -> list[list[str]]:
    """Affected intervals of a version object, as defined by the record format of the CVE Program.

    A correction applies to every later version, until a change brings the flaw back. A second correction would then
    say nothing: the publishers write one for each branch. From 1.17.0, before 2.1.0 and corrected at 1.21.19 means
    that 2.0.4 is affected.
    """
    def number(source: dict[str, Any], name: str) -> str:
        return clean(source.get(name), 60).lower().replace("\\", "").removeprefix("v")
    start, before, last = (number(version, k) for k in ("version", "lessThan", "lessThanOrEqual"))
    affected, limit = version.get("status") == "affected", last or before
    # The identifier of a commit has no order. What has a dot is a version, whatever its announced type.
    form = r"\d+\." if version.get("versionType") == "git" else r"\d"
    if not limit:
        return _single(start) if affected and re.search(form + r"|all|\*", start) else []
    if not re.match(form + (r"|\*$" if form == r"\d" else ""), limit):
        return []
    start = start.removesuffix(".*") if re.match(r"[1-9]|0\.", start) else ""
    changes = [(at, str(c.get("status"))) for c in _list(version.get("changes")) if re.fullmatch(
        form + r"\S*", at := number(c, "at")) and compare(at, endless(limit)) < (1 if last else 0)]
    found: list[list[str]] = []
    begin, corrected = start if affected else None, ""
    for at, status in sorted(changes, key=lambda change: cmp_to_key(compare)(change[0])):
        earlier = compare(at, start) < 0
        if status == "affected":
            begin, corrected = (start if earlier else at) if begin is None else begin, ""
        elif status == "unaffected" and not earlier:      # An earlier correction was made for another branch.
            if begin is None and corrected:
                begin = _next_branch(corrected, at)
            if begin is not None:
                found.append([begin, "", at, "open"])
            begin, corrected = None, at
    if begin is None and corrected and before and "*" not in limit:
        begin = _next_branch(corrected, limit)
    if begin is not None:
        found.append([begin, "", "", ""] if limit == "*" else [begin, "", limit, "" if last else "open"])
    return [entry if any(entry) else ["*"] for entry in found]


def _single(text: str) -> list[list[str]]:
    """One version, or the ranges that GitHub writes "< 2.11.5" and ">= 3.3.0, < 7.6", and Oracle "8.4.0-8.4.13"."""
    if match := re.fullmatch(r"(?:(>=?) *v?(\d\S*?) *, *)?(<=?) *v?(\d\S*)", text):
        return [[match[2] or "", "open" if match[1] == ">" else "", match[4], "open" if match[3] == "<" else ""]]
    if (match := re.fullmatch(r"(\d+(?:\.\d+)+)-(\d+(?:\.\d+)+)", text)) \
            and match[1].count(".") == match[2].count(".") and compare(match[1], match[2]) < 0:
        return [[match[1], "", match[2], ""]]
    if match := re.fullmatch(r"(?:= *v?)?(\d[\w.()+-]*)", text):
        return [["=", match[1], ""]]
    return [["*"]] if re.fullmatch(r"\*|all(?: versions)?", text) else []


def _next_branch(correction: str, following: str) -> str:
    """The first version that a correction does not reach: 11.1.3, between 11.1.2-h18 and 11.1.6-h1."""
    for one, other in zip(re.finditer(r"\d+", correction), re.findall(r"\d+", following)):
        if int(one[0]) != int(other):
            return f"{correction[:one.start()]}{int(one[0]) + 1}"
    return following


# KEV and EPSS

def _import_kev(work: _Work, text: str) -> int:
    try:
        data = json.loads(text)
    except ValueError:
        raise ImportRejected("The file ends in the middle of a record.") from None
    work.step()
    rows = [(v["cveID"], clean(v.get("vulnerabilityName"), 200), clean(v.get("dateAdded"), 10),
             clean(v.get("dueDate"), 10), clean(v.get("requiredAction"), 600),
             int(str(v.get("knownRansomwareCampaignUse")).lower() == "known"))
            for v in _list(data.get("vulnerabilities")) if _CVE.fullmatch(str(v.get("cveID")))]
    if not rows:
        raise ImportRejected("The file contains no vulnerability.")
    with work.vulns.db.transaction() as db:
        db.execute("DELETE FROM kev")
        db.executemany("INSERT OR REPLACE INTO kev VALUES (?, ?, ?, ?, ?, ?)", rows)
        work.record(db, "kev", "kev", _date(data.get("dateReleased")), len(rows))
    return len(rows)


def _import_epss(work: _Work, head: str, stream: IO[str]) -> int:
    first, _, rest = head.partition("\n")
    day = re.search(r"score_date:([\d-]{10})", first)
    if not day:
        rest = head
    count = 0

    def rows() -> Iterator[tuple[str, float, float]]:
        nonlocal count
        for line in csv.reader(_lines(rest, stream)):
            if len(line) < 3 or not _CVE.fullmatch(line[0]):
                continue
            try:
                values = float(line[1]), float(line[2])
            except ValueError:
                continue
            if not all(0 <= v <= 1 for v in values):
                continue
            count += 1
            if count % 50_000 == 1:
                work.step()
            yield line[0], *values

    with work.vulns.db.transaction() as db:
        db.execute("DELETE FROM epss")
        db.executemany("INSERT OR REPLACE INTO epss VALUES (?, ?, ?)", rows())
        if not count:
            raise ImportRejected("The file contains no vulnerability.")
        work.record(db, "epss", "epss", _date(day[1]) if day else "", count)
    return count


def _lines(head: str, stream: IO[str]) -> Iterator[str]:
    lines = head.split("\n")
    yield from lines[:-1]
    yield lines[-1] + stream.readline()
    yield from stream


# Corrected versions of distribution packages

# Only the packages whose complete revision can be read from the network are useful here.
_PACKAGES = re.compile(r"openssh|mysql-\d[\d.]*|mariadb(?:-\d[\d.]*)?|bind9|php\d[\d.]*")
_URGENCY = re.compile(r"[\w -]{1,30}")


def _import_osv(work: _Work) -> int:
    count, latest, ecosystems = 0, "", set()
    with zipfile.ZipFile(work.path) as archive, work.vulns.db.transaction() as db:
        entries = [e for e in archive.infolist() if e.filename.endswith(".json") and e.file_size < 16 << 20]
        if sum(e.file_size for e in entries) > 4 * config.MAX_FEED_BYTES:
            raise ImportRejected("The file is too large once decompressed.")
        done = [0]
        work.position = lambda: done[0] / max(len(entries), 1)
        rows: dict[tuple, tuple] = {}
        for entry in entries:
            done[0] += 1
            if done[0] % 5_000 == 1:
                work.step()
            raw = archive.read(entry)
            if not _MENTION.search(raw):
                continue
            try:
                data = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(data, dict) or data.get("withdrawn"):
                continue
            latest = max(latest, _date(data.get("modified")))
            for key, row in _notices(data):
                ecosystems.add(key[0].partition(":")[0].lower())
                # The tracker describes a CVE better than the advisory that announces it.
                if key not in rows or row[2]:
                    rows[key] = row
        if len(ecosystems) != 1 or not ecosystems <= {"debian", "ubuntu"}:
            raise ImportRejected("Only the Debian and Ubuntu archives of OSV are used.")
        name = ecosystems.pop()
        db.execute("DELETE FROM packages WHERE lower(substr(ecosystem, 1, ?)) = ?", (len(name) + 1, name + ":"))
        db.executemany("INSERT OR REPLACE INTO packages VALUES (?, ?, ?, ?, ?, ?)",
                       [(*key[:3], *row) for key, row in rows.items()])
        count = len(rows)
        work.record(db, name, "osv", latest, count)
    return count


_MENTION = re.compile(rb'"name"\s*:\s*"(?:openssh|mysql-\d|mariadb|bind9|php\d)')


def _notices(data: dict[str, Any]) -> Iterator[tuple[tuple, tuple]]:
    numbers = {m[0] for text in (data.get("id"), *(data.get("aliases") or ()), *(data.get("upstream") or ()),
                                 *(data.get("related") or ())) if (m := _CVE.search(str(text)))}
    own = _CVE.search(str(data.get("id")))
    if own:
        numbers = {own[0]}
    for affected in _list(data.get("affected")):
        package = affected.get("package") or {}
        ecosystem, name = str(package.get("ecosystem")), str(package.get("name"))
        if not _PACKAGES.fullmatch(name) or not ecosystem.startswith(("Debian:", "Ubuntu:")):
            continue
        urgency = str((affected.get("ecosystem_specific") or {}).get("urgency") or "")
        if not _URGENCY.fullmatch(urgency) or not own:
            urgency = "" if not own else "not yet assigned"
        for block in _list(affected.get("ranges")):
            introduced = ""
            for event in [*_list(block.get("events")), {}]:
                if "introduced" in event:
                    introduced = clean(event["introduced"], 120)
                elif introduced:
                    fixed = clean(event.get("fixed"), 120)
                    for number in numbers:
                        yield (ecosystem, name, number, introduced), (introduced, fixed, urgency)
                    introduced = ""
