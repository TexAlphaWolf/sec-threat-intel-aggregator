from __future__ import annotations

import json
from pathlib import Path

import pytest

from intelagg import measure, report
from intelagg.store import Store


@pytest.fixture()
def m(store: Store, demo_data: Path) -> dict:  # type: ignore[type-arg]
    return measure.measure(store, demo_data)


def source(m: dict, name: str) -> dict:  # type: ignore[type-arg]
    return next(s for s in m["sources"] if s["name"] == name)


def test_totals(m: dict) -> None:  # type: ignore[type-arg]
    t = m["totals"]
    assert m["now"] == "2026-12-02T06:00:00Z"
    assert (t["sources_with_data"], t["rows"], t["accepted"], t["listed_now"], t["in_two_or_more"]) == (
        12,
        45,
        36,
        33,
        6,
    )
    assert t["unlisted_kept"] == 1  # the C2 server Feodo Tracker dropped
    assert m["drop_networks"] == 3


def test_per_source(m: dict) -> None:  # type: ignore[type-arg]
    feodo = source(m, "feodo")
    assert feodo["churn"] == {
        "days": 1.0,
        "added": 1,
        "removed": 1,
        "first_unique": 3,
        "still_listed_from_first": 2,
        "still_listed_pct": 66.7,
    }
    assert source(m, "threatfox")["rejected"] == {"non-public address": 1, "unsupported type (sha3_384_hash)": 1}
    assert source(m, "threatfox")["duplicates"] == 1
    assert source(m, "et_compromised")["addresses_in_drop"] == 1
    assert source(m, "blocklist_de")["addresses_tor_exit"] == 1
    assert source(m, "urlhaus")["popular_domains_top"] == [{"domain": "popular.example", "rank": 1, "entries": 1}]
    assert "churn" not in source(m, "cins")
    assert {s["name"] for s in m["sources"] if s["kind"] in ("enrichment", "allowlist")} == {"epss", "tranco"}


def test_overlap_and_scores(m: dict) -> None:  # type: ignore[type-arg]
    pair = next(p for p in m["overlap"]["address"] if (p["a"], p["b"]) == ("feodo", "et_compromised"))
    assert (pair["both"], pair["jaccard"]) == (2, 0.5)
    assert m["sources_per_indicator"]["address"] == {"1": 4, "2": 3, "3": 1}
    assert sum(m["scores"]["histogram"].values()) == 33
    assert m["blocklists"]["50"]["domain"] == 1
    assert m["cve"]["kev"] == 3 and m["cve"]["kev_with_epss"] == 2 and m["cve"]["kev_ransomware"] == 1
    assert m["exports"]["stix"]["indicators"] > 0


def test_report_and_figure(m: dict, tmp_path: Path) -> None:  # type: ignore[type-arg]
    text = report.render_measure(m)
    assert text == report.render_measure(json.loads(json.dumps(m)))
    assert "| feodo | 3 | 3 (100.0%) | 3 | ipv4 3 | - |" in text
    assert "## Change between the first and the last snapshot" in text
    report.figure(m, tmp_path / "m.png")
    assert (tmp_path / "m.png").read_bytes()[:4] == b"\x89PNG"


def test_empty_database(tmp_path: Path) -> None:
    with Store(tmp_path / "db") as store, pytest.raises(ValueError, match="no snapshots"):
        measure.measure(store)


def test_download_statistics_come_from_the_fetch_log(store: Store, demo_data: Path, tmp_path: Path) -> None:
    log = tmp_path / "fetch-log.jsonl"
    log.write_text(
        "\n".join(
            json.dumps(e)
            for e in (
                {"source": "feodo", "status": "new", "bytes": 1200, "seconds": 0.4},
                {"source": "feodo", "status": "skipped", "bytes": 0, "seconds": 0},
                {"source": "urlhaus", "status": "no-key", "bytes": 0, "seconds": 0},
            )
        )
        + "\nnot json\n"
    )
    m = measure.measure(store, tmp_path)
    assert source(m, "feodo")["download"] == {"statuses": {"new": 1, "skipped": 1}, "bytes": 1200, "seconds": 0.4}
    assert m["seconds"]["download"] == 0.4
