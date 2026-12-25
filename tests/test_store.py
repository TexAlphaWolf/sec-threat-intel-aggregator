from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from intelagg.model import ParseResult, Sighting
from intelagg.store import Store, parse_iso

T0 = datetime(2026, 12, 1, tzinfo=UTC)


def result(*values: str, source: str = "feed") -> ParseResult:
    r = ParseResult(source, rows=len(values))
    r.sightings = [Sighting("ipv4", v, source) for v in values]
    return r


def test_snapshots_list_and_unlist(tmp_path: Path) -> None:
    with Store(tmp_path / "db.sqlite") as store:
        a = store.apply(result("8.8.8.8", "9.9.9.9"), T0, file="a", sha256="1", seconds=0.1)
        assert (a.added, a.removed, a.unique_values) == (2, 0, 2)
        b = store.apply(result("9.9.9.9", "1.1.1.1"), T0 + timedelta(hours=1), file="b", sha256="2", seconds=0.1)
        assert (b.added, b.removed) == (1, 1)
        listed = {v: ls[0].listed for _, v, ls in store.listings()}
        assert listed == {"8.8.8.8": False, "9.9.9.9": True, "1.1.1.1": True}
        nine = next(ls[0] for _, v, ls in store.listings(value="9.9.9.9"))
        assert (nine.observed_first, nine.observed_last) == (T0, T0 + timedelta(hours=1))
        c = store.confirm("feed", T0 + timedelta(hours=2), file="b", seconds=0.0)
        assert (c.added, c.removed, c.sha256) == (0, 0, "2")
        nine = next(ls[0] for _, v, ls in store.listings(value="9.9.9.9"))
        assert nine.observed_last == T0 + timedelta(hours=2)
        eight = next(ls[0] for _, v, ls in store.listings(value="8.8.8.8"))
        assert eight.observed_last == T0  # not touched by the confirmation
        assert store.counts() == {"ipv4": {"listed": 2, "unlisted": 1}}
        assert [s.file for s in store.snapshots("feed")] == ["a", "b", "b"]
        assert len(store.snapshots()) == 3
        with pytest.raises(ValueError, match="already stored"):
            store.apply(result("8.8.8.8"), T0, file="old", sha256="3", seconds=0)
        with pytest.raises(ValueError, match="nothing to confirm"):
            store.confirm("other", T0, file="x", seconds=0)


def test_one_value_listed_twice_in_a_snapshot_is_merged(tmp_path: Path) -> None:
    r = ParseResult("feed", rows=2)
    r.sightings = [
        Sighting("ipv4", "8.8.8.8", "feed", reported_first_seen=T0, confidence=50, port=443, tags=("a",), extra={"x": "1"}),
        Sighting("ipv4", "8.8.8.8", "feed", reported_first_seen=T0 - timedelta(days=1), reported_last_seen=T0,
                 confidence=90, port=8080, malware="m", tags=("b",), reference="r", extra={"x": "2", "y": "3"}),
    ]  # fmt: skip
    with Store(tmp_path / "db.sqlite") as store:
        stats = store.apply(r, T0, file="a", sha256="1", seconds=0)
        assert (stats.sightings, stats.unique_values) == (2, 1)
        ((_, _, [item]),) = store.listings()
        assert item.reported_first == T0 - timedelta(days=1) and item.reported_last == T0
        assert (item.confidence, item.port, item.malware, item.tags, item.reference) == (90, 443, "m", ("a", "b"), "r")
        assert item.extra == {"x": "1", "y": "3"}


def test_a_value_coming_back_keeps_its_history(tmp_path: Path) -> None:
    first = ParseResult("feed", rows=1)
    first.sightings = [Sighting("ipv4", "8.8.8.8", "feed", reported_first_seen=T0, malware="old")]
    again = ParseResult("feed", rows=1)
    again.sightings = [Sighting("ipv4", "8.8.8.8", "feed", reported_first_seen=T0 + timedelta(days=3))]
    with Store(tmp_path / "db.sqlite") as store:
        store.apply(first, T0, file="a", sha256="1", seconds=0)
        store.apply(result(), T0 + timedelta(days=1), file="b", sha256="2", seconds=0)
        store.apply(again, T0 + timedelta(days=4), file="c", sha256="3", seconds=0)
        ((_, _, [item]),) = store.listings()
        assert item.listed and item.observed_first == T0 and item.reported_first == T0 and item.malware == "old"


def test_meta_epss_allowlist_and_readonly(tmp_path: Path) -> None:
    from intelagg.model import EpssScore, EpssTable

    path = tmp_path / "db.sqlite"
    with Store(path) as store:
        store.replace_epss(EpssTable({"CVE-2024-1": EpssScore("CVE-2024-1", 0.5, 0.9)}, "v1", "2026-12-01", 1, 0))
        store.replace_allowlist(["a.example", "b.example", "a.example"])
        assert store.epss() == {"CVE-2024-1": (0.5, 0.9)}
        assert store.allowlist() == {"a.example", "b.example"}
        assert store.meta()["epss_model"] == "v1" and store.meta()["allowlist_size"] == "3"
    with Store(path, readonly=True) as ro:
        assert ro.epss() and ro.last_snapshot("x") is None
        with pytest.raises(Exception, match="readonly"):
            ro.replace_allowlist([])
    assert parse_iso(None) is None
