from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from intelagg import demo, fetch, pipeline
from intelagg.sources import BY_NAME
from intelagg.store import Store


def test_rebuild_of_the_demo(demo_data: Path) -> None:
    with Store(demo_data / "intel.db", readonly=True) as store:
        feodo = store.snapshots("feodo")
        assert [(s.added, s.removed) for s in feodo] == [(3, 0), (1, 1)]
        assert store.meta()["allowlist_size"] == "5"
        assert len(store.epss()) == 4


def test_ingest_states(tmp_path: Path) -> None:
    demo.write(tmp_path)
    feodo = BY_NAME["feodo"]
    first, second = fetch.snapshots(tmp_path, "feodo")
    with Store(tmp_path / "db") as store:
        assert pipeline.ingest_file(store, feodo, first, demo.DAY1).status == "ingested"
        assert pipeline.ingest_file(store, feodo, first, demo.DAY1).status == "up-to-date"
        assert pipeline.ingest_file(store, feodo, first, demo.DAY1 + timedelta(hours=1)).status == "confirmed"
        assert pipeline.ingest_file(store, feodo, second, demo.DAY1).status == "up-to-date"  # older than stored
        assert pipeline.ingest_file(store, feodo, second, demo.DAY2).status == "ingested"
        bad = tmp_path / "bad.json"
        bad.write_text("<html>login</html>")
        r = pipeline.ingest_file(store, feodo, bad, demo.DAY2 + timedelta(hours=1))
        assert r.status == "failed" and "HTML" in r.message
        epss = fetch.snapshots(tmp_path, "epss")[0]
        assert pipeline.ingest_file(store, BY_NAME["epss"], epss, demo.DAY1).status == "loaded"
        assert pipeline.ingest_file(store, BY_NAME["epss"], epss, demo.DAY2).status == "up-to-date"
        tranco = fetch.snapshots(tmp_path, "tranco")[0]
        r = pipeline.ingest_file(store, BY_NAME["tranco"], tranco, demo.DAY1, allow_top=2)
        assert r.message == "top 2 domains" and store.allowlist() == {"popular.example", "search.example"}


def test_update_fetches_and_ingests(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    snapshot = tmp_path / "raw" / "feodo" / "20261201T060000Z.json"
    snapshot.parent.mkdir(parents=True)
    snapshot.write_bytes(demo.feodo(False))

    def fake_fetch(source, data, **kw):  # type: ignore[no-untyped-def]
        calls.append(source.name)
        if source.name == "feodo":
            (data / "raw" / "feodo" / "meta.json").write_text('{"checked_at": "2026-12-01T06:00:00Z"}')
            return fetch.FetchResult("feodo", "new", str(snapshot))
        return fetch.FetchResult(source.name, "error", message="HTTP 500")

    monkeypatch.setattr(fetch, "fetch", fake_fetch)
    with Store(tmp_path / "db") as store:
        results = pipeline.update(store, tmp_path, ["feodo", "cins"], now=demo.DAY1)
        assert calls == ["feodo", "cins"]
        assert results[0][1] is not None and results[0][1].status == "ingested"
        assert results[1][1] is None


def test_selected() -> None:
    assert len(pipeline.selected(None)) == len(pipeline.SOURCES)
    assert [s.name for s in pipeline.selected(["cins", "feodo"])] == ["feodo", "cins"]
    with pytest.raises(KeyError, match="unknown source"):
        pipeline.selected(["nope"])


def test_unknown_source_weight_is_used_for_imported_files(tmp_path: Path) -> None:
    custom = replace(BY_NAME["cins"], name="my-list")
    path = tmp_path / "list.txt"
    path.write_text("8.8.8.8\n")
    with Store(tmp_path / "db") as store:
        assert pipeline.ingest_file(store, custom, path, demo.DAY1).status == "ingested"


def test_source_lookup() -> None:
    from intelagg import sources

    assert sources.get("feodo").weight == 0.9
    with pytest.raises(KeyError, match="unknown source 'nope'"):
        sources.get("nope")
