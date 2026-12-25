from __future__ import annotations

import json
from pathlib import Path

import pytest

from intelagg.cli import main

NOW = ["--now", "2026-12-02T06:00:00Z"]


@pytest.fixture()
def data(tmp_path: Path) -> Path:
    assert main(["demo", str(tmp_path)]) == 0
    assert main(["--data", str(tmp_path), "rebuild"]) == 0
    return tmp_path


def run(data: Path, *args: str) -> int:
    return main(["--data", str(data), *args])


def test_sources(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    assert main(["sources"]) == 0
    out = capsys.readouterr().out
    assert "urlhaus" in out and "needs ABUSECH_AUTH_KEY" in out
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "x")
    main(["sources"])
    assert "(key set)" in capsys.readouterr().out


def test_rebuild_export_lookup(data: Path, capsys: pytest.CaptureFixture[str]) -> None:
    capsys.readouterr()
    assert run(data, "rebuild") == 0
    out = capsys.readouterr().out
    assert "feodo             ingested: 3 rows, 3 indicators, +1 -1" in out
    assert "threatfox         confirmed: same file as last time" in out
    for fmt in ("stix", "csv", "jsonl", "suricata", "ipset", "rpz"):
        target = data / f"out.{fmt}"
        assert run(data, "export", "-f", fmt, "-o", str(target), *NOW) == 0
        assert target.stat().st_size > 0
    assert run(data, "export", "-f", "txt", "-t", "ipv4", *NOW) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "45.95.147.10" in lines and "185.220.101.6" not in lines
    assert run(data, "export", "-f", "txt") == 2
    assert run(data, "lookup", "hxxp://45.95.147[.]10/bins/mozi.m", *NOW) == 0
    out = capsys.readouterr().out
    assert out.startswith("url http://45.95.147.10/bins/mozi.m: score 91")
    assert "malware: Mozi" in out
    assert run(data, "lookup", "never-seen.example", *NOW) == 0
    assert "score 0 (not in any feed)" in capsys.readouterr().out
    assert run(data, "lookup", "CVE-2023-4966", "--json", *NOW) == 0
    assert json.loads(capsys.readouterr().out)["tags"] == ["ransomware"]
    assert run(data, "lookup", "10.0.0.1") == 2


def test_measure_render_ingest(data: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = data / "results"
    assert run(data, "measure", "--out", str(out)) == 0
    assert (
        "12 feeds, 45 rows, 36 accepted, 33 indicators listed now (6 by two feeds or more)" in capsys.readouterr().out
    )
    md = (out / "measure.md").read_text()
    assert (
        run(data, "render", str(out / "measure.json"), "-o", str(data / "again.md"), "--figure", str(data / "f.png"))
        == 0
    )
    assert (data / "again.md").read_text() == md
    extra = data / "extra.txt"
    extra.write_text("8.8.8.8\n")
    assert run(data, "ingest", "--source", "cins", "--file", str(extra), "--now", "2026-12-03T00:00:00Z") == 0
    assert run(data, "ingest", "--source", "cins", "--file", str(data / "nope.txt")) == 2
    assert run(data, "ingest", "--source", "nope", "--file", str(extra)) == 2
    assert run(data / "empty", "measure") == 2


def test_rebuild_reports_a_broken_snapshot(data: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (data / "raw" / "cins" / "20261203T000000Z.txt").write_text("<html>blocked</html>")
    assert run(data, "rebuild", "--source", "cins") == 1
    assert "failed" in capsys.readouterr().out


def test_fetch_and_update_offline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from intelagg import fetch

    monkeypatch.setattr(fetch.urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(OSError("offline")))
    assert run(tmp_path, "fetch", "--source", "cins") == 1
    assert "error OSError: offline" in capsys.readouterr().out
    assert run(tmp_path, "update", "--source", "cins", "--force") == 1
    assert "download error" in capsys.readouterr().out
