"""One parser per feed format. Each takes the downloaded bytes and returns sightings plus what it rejected and why.

The abuse.ch CSV parsers read the column names from the header line, so a column added or moved by the feed does not
shift every value into the wrong field. A file that is not the expected format at all (an HTML error page, a login
prompt) raises FormatError instead of producing zero rows that look like an empty feed.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
import zipfile
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

from intelagg.model import EpssScore, EpssTable, ParseResult, Sighting
from intelagg.normalize import Rejected, normalize


class FormatError(ValueError):
    """The file is not in the format this source is supposed to publish."""


_STAMP = re.compile(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})")


def when(text: str | None) -> datetime | None:
    """abuse.ch writes `2025-03-01 12:34:56` (UTC); others ISO 8601. Empty or unparsable: None."""
    if not text:
        return None
    match = _STAMP.search(text)
    if match:
        return datetime.fromisoformat(f"{match.group(1)}T{match.group(2)}").replace(tzinfo=UTC)
    try:
        day = datetime.fromisoformat(text.strip()[:10])
    except ValueError:
        return None
    return day.replace(tzinfo=UTC)


def _text(data: bytes) -> str:
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    elif data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = [n for n in archive.namelist() if not n.endswith("/")]
            if not names:
                raise FormatError("empty zip archive")
            data = archive.read(names[0])
    text = data.decode("utf-8-sig", errors="replace")
    head = text.lstrip()[:200].lower()
    if head.startswith(("<!doctype html", "<html")):
        raise FormatError("got an HTML page instead of data (wrong URL, or a missing or invalid key)")
    return text


def _tags(text: str | None) -> tuple[str, ...]:
    if not text or text.strip().lower() in ("none", "null", "n/a"):
        return ()
    return tuple(sorted({t.strip().lower() for t in text.split(",") if t.strip()}))


_NULLS = {"none", "null", "n/a"}


def _blank(value: str) -> str:
    """abuse.ch writes an empty field as `None` or `n/a`."""
    value = value.strip()
    return "" if value.lower() in _NULLS else value


def _names(line: str) -> list[str]:
    return [n.strip().strip('"').strip() for n in next(csv.reader([line], skipinitialspace=True), [])]


def _table(data: bytes, must_have: str) -> tuple[list[dict[str, str]], datetime | None]:
    """The abuse.ch CSV layout: `#` comment lines, the column names in the last comment line before the data
    (or in the first data line), values quoted, sometimes with a space after each comma."""
    feed_time = None
    header: str | None = None
    body: list[str] = []
    for line in _text(data).splitlines():
        if line.startswith("#"):
            content = line[1:].strip()
            if not body and "," in content and must_have in _names(content):
                header = content
            elif feed_time is None and any(w in content.lower() for w in ("updated", "generated", "created")):
                feed_time = when(content)
            continue
        if line.strip():
            body.append(line)
    if header is None:
        if body and must_have in _names(body[0]):
            header = body.pop(0)
        else:
            raise FormatError(f"no header line with a {must_have!r} column")
    names = _names(header)
    rows = []
    for values in csv.reader(body, skipinitialspace=True):
        rows.append({name: _blank(value) for name, value in zip(names, values, strict=False)})
    return rows, feed_time


def _add(result: ParseResult, raw: str, kind: str, *, count: bool = True, **fields: Any) -> Sighting | None:
    """Normalize one value and record it (or the reason it was rejected). `count`: this value is a row of the file,
    not a second name for the previous row's object."""
    if count:
        result.rows += 1
    try:
        itype, value = normalize(raw, kind)
    except Rejected as exc:
        if count:
            result.reject(exc.reason, raw)
        return None
    sighting = Sighting(itype, value, result.source, **fields)
    result.sightings.append(sighting)
    return sighting


def urlhaus_csv(source: str, data: bytes) -> ParseResult:
    rows, feed_time = _table(data, "url")
    result = ParseResult(source, feed_time=feed_time)
    for row in rows:
        _add(
            result,
            row.get("url", ""),
            "url",
            reported_first_seen=when(row.get("dateadded")),
            reported_last_seen=when(row.get("last_online")),
            tags=_tags(row.get("tags")),
            reference=row.get("urlhaus_link") or None,
            extra={k: row[k] for k in ("url_status", "threat") if row.get(k)},
        )
    return result


_THREATFOX_KINDS = {
    "ip:port": "ip",
    "domain": "domain",
    "url": "url",
    "md5_hash": "md5",
    "sha1_hash": "sha1",
    "sha256_hash": "sha256",
}


def _split_port(value: str) -> tuple[str, int | None]:
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdigit():
        return value, None
    return host.strip("[]"), int(port)


def threatfox_csv(source: str, data: bytes) -> ParseResult:
    rows, feed_time = _table(data, "ioc_value")
    result = ParseResult(source, feed_time=feed_time)
    for row in rows:
        raw = row.get("ioc_value", "")
        ioc_type = row.get("ioc_type", "").lower()
        kind = _THREATFOX_KINDS.get(ioc_type)
        if kind is None:
            result.rows += 1
            result.reject(f"unsupported type ({ioc_type or 'none'})", raw)
            continue
        port = None
        if ioc_type == "ip:port":
            raw, port = _split_port(raw)
        confidence = row.get("confidence_level", "")
        malware = row.get("malware_printable") or row.get("fk_malware") or None
        _add(
            result,
            raw,
            kind,
            reported_first_seen=when(row.get("first_seen_utc")),
            reported_last_seen=when(row.get("last_seen_utc")),
            confidence=int(confidence) if confidence.isdigit() else None,
            port=port,
            malware=None if malware in ("unknown", "Unknown malware") else malware,
            tags=_tags(row.get("tags")),
            reference=row.get("reference") or None,
            extra={k: row[k] for k in ("threat_type", "is_compromised") if row.get(k)},
        )
    return result


def bazaar_csv(source: str, data: bytes) -> ParseResult:
    """One row is one file: its SHA-256 counts the row, MD5 and SHA-1 are added as the same file's other names."""
    rows, feed_time = _table(data, "sha256_hash")
    result = ParseResult(source, feed_time=feed_time)
    for row in rows:
        signature = row.get("signature") or None
        fields: dict[str, Any] = {
            "reported_first_seen": when(row.get("first_seen_utc")),
            "malware": None if signature in ("n/a", "null") else signature,
            "extra": {k: row[k] for k in ("file_type_guess", "sha256_hash") if row.get(k) and row[k] != "n/a"},
        }
        if _add(result, row.get("sha256_hash", ""), "sha256", **fields):
            for column, kind in (("md5_hash", "md5"), ("sha1_hash", "sha1")):
                _add(result, row.get(column, ""), kind, count=False, **{**fields, "extra": dict(fields["extra"])})
    return result


def _json(data: bytes) -> Any:
    try:
        return json.loads(_text(data))
    except json.JSONDecodeError as exc:
        raise FormatError(f"not JSON: {exc.msg}") from None


def feodo_json(source: str, data: bytes) -> ParseResult:
    entries = _json(data)
    if not isinstance(entries, list):
        raise FormatError("expected a JSON list of C2 servers")
    result = ParseResult(source)
    for entry in entries:
        if not isinstance(entry, dict) or "ip_address" not in entry:
            result.rows += 1
            result.reject("malformed entry", str(entry))
            continue
        port = entry.get("port")
        _add(
            result,
            str(entry["ip_address"]),
            "ip",
            reported_first_seen=when(entry.get("first_seen")),
            reported_last_seen=when(entry.get("last_online")),
            port=port if isinstance(port, int) else None,
            malware=entry.get("malware") or None,
            extra={k: str(entry[k]) for k in ("status", "as_name", "country") if entry.get(k)},
        )
    return result


def kev_json(source: str, data: bytes) -> ParseResult:
    doc = _json(data)
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise FormatError("expected the CISA KEV catalog (an object with a 'vulnerabilities' list)")
    result = ParseResult(source, feed_time=when(doc.get("dateReleased")))
    for entry in doc["vulnerabilities"]:
        entry = entry if isinstance(entry, dict) else {}
        ransomware = str(entry.get("knownRansomwareCampaignUse", "")).lower() == "known"
        added = _add(
            result,
            str(entry.get("cveID", "")),
            "cve",
            reported_first_seen=when(entry.get("dateAdded")),
            tags=("ransomware",) if ransomware else (),
            extra={
                k: str(entry[k]) for k in ("vendorProject", "product", "vulnerabilityName", "dueDate") if entry.get(k)
            },
        )
        if added is not None:
            added.reference = f"https://nvd.nist.gov/vuln/detail/{added.value}"
    return result


def spamhaus_drop(source: str, data: bytes) -> ParseResult:
    """JSON lines: one `{"cidr": ..., "sblid": ..., "rir": ...}` per network, then a metadata line."""
    result = ParseResult(source)
    seen_json = False
    for line in _text(data).splitlines():
        line = line.strip()
        if not line or line.startswith((";", "#")):
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            raise FormatError("expected JSON lines") from None
        seen_json = True
        if not isinstance(entry, dict):
            continue
        if entry.get("type") == "metadata":
            stamp = entry.get("timestamp")
            if isinstance(stamp, int | float):
                result.feed_time = datetime.fromtimestamp(stamp, UTC)
            continue
        extra = {k: str(entry[k]) for k in ("sblid", "rir") if entry.get(k)}
        _add(result, str(entry.get("cidr", "")), "cidr", extra=extra)
    if not seen_json:
        raise FormatError("no entries")
    return result


def _lines(data: bytes) -> Iterable[str]:
    for line in _text(data).splitlines():
        line = line.strip()
        if line and not line.startswith(("#", ";", "//")):
            yield line


def ip_list(source: str, data: bytes) -> ParseResult:
    """One address or network per line; anything after whitespace is a comment."""
    result = ParseResult(source)
    for line in _lines(data):
        _add(result, line.split()[0], "cidr")
    return result


def url_list(source: str, data: bytes) -> ParseResult:
    result = ParseResult(source)
    for line in _lines(data):
        _add(result, line, "url")
    return result


PARSERS: dict[str, Callable[[str, bytes], ParseResult]] = {
    "urlhaus_csv": urlhaus_csv,
    "threatfox_csv": threatfox_csv,
    "bazaar_csv": bazaar_csv,
    "feodo_json": feodo_json,
    "kev_json": kev_json,
    "spamhaus_drop": spamhaus_drop,
    "ip_list": ip_list,
    "url_list": url_list,
}


def epss_csv(data: bytes) -> EpssTable:
    """`#model_version:v2025.03.14,score_date:2025-03-20T00:00:00+0000`, then `cve,epss,percentile`."""
    table = EpssTable()
    header_seen = False
    for line in _text(data).splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            for part in line[1:].split(","):
                key, _, value = part.partition(":")
                if key.strip() == "model_version":
                    table.model_version = value.strip()
                elif key.strip() == "score_date":
                    table.score_date = value.strip()[:10]
            continue
        if not header_seen:
            if not line.lower().startswith("cve,"):
                raise FormatError("expected the EPSS header 'cve,epss,percentile'")
            header_seen = True
            continue
        table.rows += 1
        fields = line.split(",")
        try:
            _, name = normalize(fields[0], "cve")
            score = EpssScore(name, float(fields[1]), float(fields[2]))
        except (Rejected, IndexError, ValueError):
            table.rejected += 1
            continue
        if 0 <= score.epss <= 1 and 0 <= score.percentile <= 1:
            table.scores[name] = score
        else:
            table.rejected += 1
    if not header_seen:
        raise FormatError("no EPSS rows")
    return table


def tranco_csv(data: bytes, top: int) -> list[str]:
    """The Tranco list: `rank,domain`, most popular first. Returns the first `top` domains, normalized."""
    names: list[str] = []
    for line in _text(data).splitlines():
        rank, _, name = line.strip().partition(",")
        if not rank.isdigit():
            if names or rank.lower() != "rank":
                raise FormatError("expected 'rank,domain' lines")
            continue
        try:
            names.append(normalize(name, "domain")[1])
        except Rejected:
            continue
        if len(names) >= top:
            break
    return names
