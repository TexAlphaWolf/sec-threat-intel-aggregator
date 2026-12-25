"""The SQLite store: one row per indicator, one per (indicator, source) listing, one per ingested snapshot.

A listing keeps when the source first and last listed it (`observed_first`, `observed_last`) and whether it is in the
source's latest snapshot (`listed`). An indicator that leaves a feed is not deleted: its score decays with the time
since it was last listed, so a C2 address that comes back next week keeps its history.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from intelagg.model import EpssTable, ParseResult, Sighting

SCHEMA = """
CREATE TABLE IF NOT EXISTS indicator (
    id INTEGER PRIMARY KEY,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    UNIQUE (type, value)
);
CREATE TABLE IF NOT EXISTS sighting (
    indicator INTEGER NOT NULL REFERENCES indicator (id),
    source TEXT NOT NULL,
    listed INTEGER NOT NULL,
    observed_first TEXT NOT NULL,
    observed_last TEXT NOT NULL,
    reported_first TEXT,
    reported_last TEXT,
    confidence INTEGER,
    port INTEGER,
    malware TEXT,
    tags TEXT NOT NULL DEFAULT '',
    reference TEXT,
    extra TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (indicator, source)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sighting_source ON sighting (source, listed);
CREATE TABLE IF NOT EXISTS snapshot (
    source TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    file TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    feed_time TEXT,
    rows INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    sightings INTEGER NOT NULL,
    unique_values INTEGER NOT NULL,
    rejected TEXT NOT NULL,
    examples TEXT NOT NULL,
    added INTEGER NOT NULL,
    removed INTEGER NOT NULL,
    seconds REAL NOT NULL,
    PRIMARY KEY (source, observed_at)
);
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, epss REAL NOT NULL, percentile REAL NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS allowlist (value TEXT PRIMARY KEY, rank INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def iso(moment: datetime | None) -> str | None:
    return None if moment is None else moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text: str | None) -> datetime | None:
    return None if not text else datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


@dataclass(slots=True)
class Listing:
    """One row of `sighting`, as scoring and reports read it."""

    source: str
    listed: bool
    observed_first: datetime
    observed_last: datetime
    reported_first: datetime | None
    reported_last: datetime | None
    confidence: int | None
    port: int | None
    malware: str | None
    tags: tuple[str, ...]
    reference: str | None
    extra: dict[str, str]


@dataclass(slots=True)
class SnapshotStats:
    source: str
    observed_at: str
    file: str
    sha256: str
    feed_time: str | None
    rows: int
    accepted: int
    sightings: int
    unique_values: int
    rejected: dict[str, int]
    examples: dict[str, str]
    added: int
    removed: int
    seconds: float


def _merge(sightings: list[Sighting]) -> dict[tuple[str, str], Sighting]:
    """A feed can list one value several times (ThreatFox with two ports, MalwareBazaar's MD5 of two rows):
    one listing per value, keeping the earliest first-seen, the latest last-seen and the highest confidence."""
    merged: dict[tuple[str, str], Sighting] = {}
    for s in sightings:
        key = (s.type, s.value)
        old = merged.get(key)
        if old is None:
            merged[key] = s
            continue
        if s.reported_first_seen and (
            old.reported_first_seen is None or s.reported_first_seen < old.reported_first_seen
        ):
            old.reported_first_seen = s.reported_first_seen
        if s.reported_last_seen and (old.reported_last_seen is None or s.reported_last_seen > old.reported_last_seen):
            old.reported_last_seen = s.reported_last_seen
        if s.confidence is not None and (old.confidence is None or s.confidence > old.confidence):
            old.confidence = s.confidence
        old.tags = tuple(sorted(set(old.tags) | set(s.tags)))
        old.port = old.port if old.port is not None else s.port
        old.malware = old.malware or s.malware
        old.reference = old.reference or s.reference
        for k, v in s.extra.items():
            old.extra.setdefault(k, v)
    return merged


class Store:
    def __init__(self, path: Path | str, *, readonly: bool = False) -> None:
        self.path = Path(path)
        if readonly:
            self.db = sqlite3.connect(f"file:{self.path.as_posix()}?mode=ro", uri=True, check_same_thread=False)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.db = sqlite3.connect(self.path, check_same_thread=False)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript(SCHEMA)
        self.db.execute("PRAGMA foreign_keys=ON")

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # --- writing -------------------------------------------------------------------------------------------

    def last_snapshot(self, source: str) -> SnapshotStats | None:
        row = self.db.execute(
            "SELECT * FROM snapshot WHERE source = ? ORDER BY observed_at DESC LIMIT 1", (source,)
        ).fetchone()
        return None if row is None else self._stats(row)

    def snapshots(self, source: str | None = None) -> list[SnapshotStats]:
        sql = "SELECT * FROM snapshot" + (" WHERE source = ?" if source else "") + " ORDER BY source, observed_at"
        return [self._stats(row) for row in self.db.execute(sql, (source,) if source else ())]

    @staticmethod
    def _stats(row: tuple[object, ...]) -> SnapshotStats:
        (source, observed_at, file, sha, feed_time, rows, accepted, sightings, uniq, rejected, examples, added,
         removed, seconds) = row  # fmt: skip
        return SnapshotStats(
            str(source), str(observed_at), str(file), str(sha), None if feed_time is None else str(feed_time),
            int(str(rows)), int(str(accepted)), int(str(sightings)), int(str(uniq)), json.loads(str(rejected)),
            json.loads(str(examples)), int(str(added)), int(str(removed)), float(str(seconds)),
        )  # fmt: skip

    def apply(
        self, result: ParseResult, observed_at: datetime, *, file: str, sha256: str, seconds: float
    ) -> SnapshotStats:
        """Make `result` the source's latest snapshot: its values are listed, the source's other values are not."""
        source = result.source
        when = iso(observed_at)
        merged = _merge(result.sightings)
        last = self.last_snapshot(source)
        if last is not None and when is not None and when <= last.observed_at:
            raise ValueError(f"{source}: a snapshot observed at {last.observed_at} is already stored")
        with self.db:
            cur = self.db.cursor()
            cur.execute("DROP TABLE IF EXISTS temp.incoming")
            cur.execute("DROP TABLE IF EXISTS temp.previous")
            cur.execute(
                "CREATE TEMP TABLE incoming (type TEXT, value TEXT, rf TEXT, rl TEXT, conf INTEGER, port INTEGER, "
                "malware TEXT, tags TEXT, ref TEXT, extra TEXT)"
            )
            cur.executemany(
                "INSERT INTO incoming VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    (
                        s.type,
                        s.value,
                        iso(s.reported_first_seen),
                        iso(s.reported_last_seen),
                        s.confidence,
                        s.port,
                        s.malware,
                        ",".join(s.tags),
                        s.reference,
                        json.dumps(s.extra, sort_keys=True),
                    )
                    for s in merged.values()
                ),
            )
            cur.execute(
                "CREATE TEMP TABLE previous AS SELECT indicator FROM sighting WHERE source = ? AND listed = 1",
                (source,),
            )
            cur.execute("INSERT OR IGNORE INTO indicator (type, value) SELECT type, value FROM incoming")
            cur.execute("UPDATE sighting SET listed = 0 WHERE source = ? AND listed = 1", (source,))
            cur.execute(
                """
                INSERT INTO sighting (indicator, source, listed, observed_first, observed_last, reported_first,
                                      reported_last, confidence, port, malware, tags, reference, extra)
                SELECT i.id, ?, 1, ?, ?, n.rf, n.rl, n.conf, n.port, n.malware, n.tags, n.ref, n.extra
                FROM incoming n JOIN indicator i ON i.type = n.type AND i.value = n.value WHERE true
                ON CONFLICT (indicator, source) DO UPDATE SET
                    listed = 1,
                    observed_last = excluded.observed_last,
                    reported_first = COALESCE(MIN(sighting.reported_first, excluded.reported_first),
                                              sighting.reported_first, excluded.reported_first),
                    reported_last = COALESCE(MAX(sighting.reported_last, excluded.reported_last),
                                             sighting.reported_last, excluded.reported_last),
                    confidence = excluded.confidence,
                    port = COALESCE(excluded.port, sighting.port),
                    malware = COALESCE(excluded.malware, sighting.malware),
                    tags = excluded.tags,
                    reference = COALESCE(excluded.reference, sighting.reference),
                    extra = excluded.extra
                """,
                (source, when, when),
            )
            added = cur.execute(
                "SELECT COUNT(*) FROM sighting WHERE source = ? AND listed = 1 "
                "AND indicator NOT IN (SELECT indicator FROM previous)",
                (source,),
            ).fetchone()[0]
            removed = cur.execute(
                "SELECT COUNT(*) FROM previous WHERE indicator NOT IN "
                "(SELECT indicator FROM sighting WHERE source = ? AND listed = 1)",
                (source,),
            ).fetchone()[0]
            stats = SnapshotStats(
                source, str(when), file, sha256, iso(result.feed_time), result.rows, result.accepted,
                len(result.sightings), len(merged), dict(result.rejected), dict(result.examples), added, removed,
                round(seconds, 3),
            )  # fmt: skip
            self._insert_snapshot(cur, stats)
            cur.execute("DROP TABLE temp.incoming")
            cur.execute("DROP TABLE temp.previous")
        return stats

    def confirm(self, source: str, observed_at: datetime, *, file: str, seconds: float) -> SnapshotStats:
        """The source published the same file again: everything it lists is still listed, now."""
        last = self.last_snapshot(source)
        if last is None:
            raise ValueError(f"{source}: nothing to confirm")
        when = str(iso(observed_at))
        with self.db:
            self.db.execute("UPDATE sighting SET observed_last = ? WHERE source = ? AND listed = 1", (when, source))
            stats = SnapshotStats(
                source, when, file, last.sha256, last.feed_time, last.rows, last.accepted, last.sightings,
                last.unique_values, last.rejected, last.examples, 0, 0, round(seconds, 3),
            )  # fmt: skip
            self._insert_snapshot(self.db.cursor(), stats)
        return stats

    @staticmethod
    def _insert_snapshot(cur: sqlite3.Cursor, s: SnapshotStats) -> None:
        cur.execute(
            "INSERT INTO snapshot VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (s.source, s.observed_at, s.file, s.sha256, s.feed_time, s.rows, s.accepted, s.sightings,
             s.unique_values, json.dumps(s.rejected, sort_keys=True), json.dumps(s.examples, sort_keys=True),
             s.added, s.removed, s.seconds),
        )  # fmt: skip

    def replace_epss(self, table: EpssTable) -> None:
        with self.db:
            self.db.execute("DELETE FROM epss")
            self.db.executemany(
                "INSERT INTO epss VALUES (?, ?, ?)", ((s.cve, s.epss, s.percentile) for s in table.scores.values())
            )
            self.set_meta(
                epss_model=table.model_version,
                epss_date=table.score_date,
                epss_rows=str(table.rows),
                epss_rejected=str(table.rejected),
            )

    def replace_allowlist(self, names: list[str]) -> None:
        with self.db:
            self.db.execute("DELETE FROM allowlist")
            self.db.executemany(
                "INSERT OR IGNORE INTO allowlist VALUES (?, ?)", ((n, i + 1) for i, n in enumerate(names))
            )
            self.set_meta(allowlist_size=str(len(names)))

    def set_meta(self, **values: str) -> None:
        self.db.executemany("INSERT OR REPLACE INTO meta VALUES (?, ?)", values.items())

    # --- reading -------------------------------------------------------------------------------------------

    def meta(self) -> dict[str, str]:
        return {str(k): str(v) for k, v in self.db.execute("SELECT key, value FROM meta")}

    def epss(self) -> dict[str, tuple[float, float]]:
        return {str(c): (float(e), float(p)) for c, e, p in self.db.execute("SELECT cve, epss, percentile FROM epss")}

    def allowlist(self) -> set[str]:
        return {str(v) for (v,) in self.db.execute("SELECT value FROM allowlist")}

    def counts(self) -> dict[str, dict[str, int]]:
        """Indicators per type: how many are listed by some source now, and how many only were."""
        out: dict[str, dict[str, int]] = {}
        sql = (
            "SELECT i.type, MAX(s.listed) AS now, COUNT(*) FROM indicator i JOIN sighting s ON s.indicator = i.id "
            "GROUP BY i.id"
        )
        for itype, now, _ in self.db.execute(sql):
            entry = out.setdefault(str(itype), {"listed": 0, "unlisted": 0})
            entry["listed" if now else "unlisted"] += 1
        return out

    def listings(
        self, *, itype: str | None = None, value: str | None = None
    ) -> Iterator[tuple[str, str, list[Listing]]]:
        """Every indicator with all its listings, grouped, in a stable order."""
        sql = (
            "SELECT i.id, i.type, i.value, s.source, s.listed, s.observed_first, s.observed_last, s.reported_first, "
            "s.reported_last, s.confidence, s.port, s.malware, s.tags, s.reference, s.extra "
            "FROM indicator i JOIN sighting s ON s.indicator = i.id"
        )
        where, args = [], []
        if itype:
            where.append("i.type = ?")
            args.append(itype)
        if value:
            where.append("i.value = ?")
            args.append(value)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY i.id, s.source"
        current: int | None = None
        group: list[Listing] = []
        head = ("", "")
        for row in self.db.execute(sql, args):
            if row[0] != current:
                if current is not None:
                    yield head[0], head[1], group
                current, head, group = row[0], (row[1], row[2]), []
            group.append(
                Listing(
                    source=row[3],
                    listed=bool(row[4]),
                    observed_first=parse_iso(row[5]) or datetime.min.replace(tzinfo=UTC),
                    observed_last=parse_iso(row[6]) or datetime.min.replace(tzinfo=UTC),
                    reported_first=parse_iso(row[7]),
                    reported_last=parse_iso(row[8]),
                    confidence=row[9],
                    port=row[10],
                    malware=row[11],
                    tags=tuple(t for t in row[12].split(",") if t),
                    reference=row[13],
                    extra=json.loads(row[14]),
                )
            )
        if current is not None:
            yield head[0], head[1], group

    def networks(self, sources: tuple[str, ...]) -> list[str]:
        """The networks those sources list now (for containment: an address inside a DROP netblock)."""
        marks = ",".join("?" * len(sources))
        sql = (
            "SELECT DISTINCT i.value FROM indicator i JOIN sighting s ON s.indicator = i.id "
            f"WHERE i.type = 'cidr' AND s.listed = 1 AND s.source IN ({marks})"
        )
        return [str(v) for (v,) in self.db.execute(sql, sources)]
