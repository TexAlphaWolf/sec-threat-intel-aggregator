"""Fetch, parse and store, source by source. A source that fails does not stop the others."""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from intelagg import fetch
from intelagg.parsers import PARSERS, FormatError, epss_csv, tranco_csv
from intelagg.sources import SOURCES, Source
from intelagg.store import SnapshotStats, Store, iso

ALLOWLIST_TOP = 10_000  # the Tranco domains treated as popular


@dataclass(slots=True)
class IngestResult:
    source: str
    status: str  # ingested | confirmed | up-to-date | loaded | failed
    message: str = ""
    stats: SnapshotStats | None = None


def ingest_file(
    store: Store, source: Source, path: Path, observed_at: datetime, *, allow_top: int = ALLOWLIST_TOP
) -> IngestResult:
    started = time.monotonic()
    digest = fetch.sha256(path)
    try:
        data = path.read_bytes()
        if source.fmt in ("epss", "tranco"):
            meta = store.meta()
            if meta.get(f"{source.name}_sha256") == digest:
                return IngestResult(source.name, "up-to-date")
            if source.fmt == "epss":
                table = epss_csv(data)
                store.replace_epss(table)
                message = f"{len(table.scores):,} CVEs (model {table.model_version}, scores of {table.score_date})"
            else:
                names = tranco_csv(data, allow_top)
                store.replace_allowlist(names)
                message = f"top {len(names):,} domains"
            with store.db:
                store.set_meta(**{f"{source.name}_sha256": digest, f"{source.name}_at": str(iso(observed_at))})
            return IngestResult(source.name, "loaded", message)
        last = store.last_snapshot(source.name)
        if last is not None and last.sha256 == digest:
            if str(iso(observed_at)) <= last.observed_at:
                return IngestResult(source.name, "up-to-date")
            stats = store.confirm(source.name, observed_at, file=path.name, seconds=time.monotonic() - started)
            return IngestResult(source.name, "confirmed", "same file as last time", stats)
        if last is not None and str(iso(observed_at)) <= last.observed_at:
            return IngestResult(source.name, "up-to-date")
        result = PARSERS[source.fmt](source.name, data)
    except FormatError as exc:
        return IngestResult(source.name, "failed", f"{path.name}: {exc}")
    stats = store.apply(result, observed_at, file=path.name, sha256=digest, seconds=time.monotonic() - started)
    return IngestResult(source.name, "ingested", "", stats)


def selected(names: list[str] | None) -> list[Source]:
    if not names:
        return list(SOURCES)
    wanted = set(names)
    unknown = wanted - {s.name for s in SOURCES}
    if unknown:
        raise KeyError(f"unknown source(s): {', '.join(sorted(unknown))}")
    return [s for s in SOURCES if s.name in wanted]


def update(
    store: Store,
    data: Path,
    names: list[str] | None = None,
    *,
    now: datetime | None = None,
    force: bool = False,
    key: str | None = None,
) -> list[tuple[fetch.FetchResult, IngestResult | None]]:
    now = now or datetime.now(UTC).replace(microsecond=0)
    out: list[tuple[fetch.FetchResult, IngestResult | None]] = []
    for source in selected(names):
        fetched = fetch.fetch(source, data, now=now, force=force, key=key)
        ingested = None
        if fetched.file:
            checked = fetch.read_meta(data, source.name).get("checked_at")
            observed = datetime.strptime(checked, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC) if checked else now
            ingested = ingest_file(store, source, Path(fetched.file), observed)
        out.append((fetched, ingested))
    return out


def rebuild(store: Store, data: Path, names: list[str] | None = None) -> list[IngestResult]:
    """Ingest every stored snapshot again, oldest first (after a parser change, or into a new database)."""
    out: list[IngestResult] = []
    for source in selected(names):
        for path in fetch.snapshots(data, source.name):
            out.append(ingest_file(store, source, path, fetch.snapshot_time(path)))
    return out
