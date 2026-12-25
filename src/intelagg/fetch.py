"""Download feeds politely and keep every snapshot.

Each source is fetched at most as often as its publisher asks (Spamhaus: once an hour), with a conditional request
when the server supports it. Snapshots are kept as downloaded, under `raw/<source>/<UTC time>.<ext>`, so a parser fix
can be re-run on old data and the measurements can be reproduced. The abuse.ch Auth-Key travels only in the request
URL: it is never written to a file, and messages are built from the status code and the error's reason, not the URL.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

from intelagg import __version__
from intelagg.sources import KEY_ENV, Source

USER_AGENT = f"intelagg/{__version__} (+https://github.com/TexAlphaWolf/sec-threat-intel-aggregator)"
MAX_BYTES = 512 * 1024 * 1024
STAMP = "%Y%m%dT%H%M%SZ"


@dataclass(slots=True)
class FetchResult:
    source: str
    status: str  # new | unchanged | skipped | no-key | error
    file: str | None = None  # the snapshot to ingest (new, or the latest one when unchanged)
    bytes: int = 0
    seconds: float = 0.0
    message: str = ""
    at: str = ""


def raw_dir(data: Path, source: str) -> Path:
    return data / "raw" / source


def extension(source: Source) -> str:
    path = urlsplit(source.url).path
    for ext in (".csv.gz", ".csv.zip", ".json", ".csv", ".txt", ".zip", ".gz"):
        if path.endswith(ext):
            return ext
    return ".txt"


def snapshots(data: Path, source: str) -> list[Path]:
    folder = raw_dir(data, source)
    if not folder.is_dir():
        return []
    return sorted(p for p in folder.iterdir() if p.is_file() and p.name[:1].isdigit())


def snapshot_time(path: Path) -> datetime:
    return datetime.strptime(path.name.split(".")[0], STAMP).replace(tzinfo=UTC)


def _meta_path(data: Path, source: str) -> Path:
    return raw_dir(data, source) / "meta.json"


def read_meta(data: Path, source: str) -> dict[str, str]:
    try:
        meta: dict[str, str] = json.loads(_meta_path(data, source).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return meta


def _write_meta(data: Path, source: str, meta: dict[str, str]) -> None:
    path = _meta_path(data, source)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(meta, indent=1, sort_keys=True), encoding="utf-8")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def auth_key() -> str | None:
    value = os.environ.get(KEY_ENV, "").strip()
    return value or None


def _log(data: Path, result: FetchResult) -> None:
    data.mkdir(parents=True, exist_ok=True)
    with (data / "fetch-log.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(asdict(result), sort_keys=True) + "\n")


def fetch(
    source: Source,
    data: Path,
    *,
    now: datetime | None = None,
    force: bool = False,
    timeout: float = 120,
    key: str | None = None,
) -> FetchResult:
    now = now or datetime.now(UTC)
    result = FetchResult(source.name, "error", at=now.strftime("%Y-%m-%dT%H:%M:%SZ"))
    key = key if key is not None else auth_key()
    if source.needs_key and not key:
        result.status = "no-key"
        result.message = f"needs a free abuse.ch Auth-Key in the {KEY_ENV} environment variable"
        _log(data, result)
        return result
    meta = read_meta(data, source.name)
    previous = snapshots(data, source.name)
    checked = meta.get("checked_at")
    if checked and not force:
        age = (now - datetime.strptime(checked, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)).total_seconds()
        if 0 <= age < source.min_interval:
            result.status = "skipped"
            result.file = str(previous[-1]) if previous else None
            result.message = (
                f"checked {age / 60:.0f} min ago; the publisher asks for at most one download "
                f"every {source.min_interval // 60} min"
            )
            _log(data, result)
            return result
    url = source.url.replace("{key}", quote(key or "", safe=""))
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if previous and not force:
        if meta.get("etag"):
            request.add_header("If-None-Match", meta["etag"])
        if meta.get("last_modified"):
            request.add_header("If-Modified-Since", meta["last_modified"])
    started = time.monotonic()
    folder = raw_dir(data, source.name)
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / (now.strftime(STAMP) + extension(source))
    partial = target.with_name(target.name + ".part")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response, partial.open("wb") as out:
            size = 0
            while block := response.read(1 << 20):
                size += len(block)
                if size > MAX_BYTES:
                    raise OSError(f"larger than {MAX_BYTES // (1 << 20)} MB")
                out.write(block)
            etag = response.headers.get("ETag")
            modified = response.headers.get("Last-Modified")
    except urllib.error.HTTPError as exc:
        exc.close()  # an HTTP error carries the open response; Python 3.14 warns if it is left to the collector
        partial.unlink(missing_ok=True)
        result.seconds = round(time.monotonic() - started, 3)
        if exc.code == 304:
            result.status = "unchanged"
            result.file = str(previous[-1]) if previous else None
            meta["checked_at"] = result.at
            _write_meta(data, source.name, meta)
        else:
            hint = " (check the Auth-Key)" if source.needs_key and exc.code in (401, 403, 404) else ""
            result.message = f"HTTP {exc.code} {exc.reason}{hint}"
        _log(data, result)
        return result
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        partial.unlink(missing_ok=True)
        result.seconds = round(time.monotonic() - started, 3)
        reason = getattr(exc, "reason", None) or exc
        result.message = f"{type(exc).__name__}: {reason}".replace(key or "\0", "***")
        _log(data, result)
        return result
    result.seconds = round(time.monotonic() - started, 3)
    result.bytes = size
    meta.update({"checked_at": result.at, "etag": etag or "", "last_modified": modified or ""})
    if previous and sha256(partial) == sha256(previous[-1]):
        partial.unlink()
        result.status = "unchanged"
        result.file = str(previous[-1])
    else:
        partial.replace(target)
        result.status = "new"
        result.file = str(target)
    _write_meta(data, source.name, meta)
    _log(data, result)
    return result
