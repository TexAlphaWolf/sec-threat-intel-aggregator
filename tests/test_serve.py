from __future__ import annotations

import json
import shutil
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from intelagg import fetch, pipeline, serve


@pytest.fixture()
def service(demo_data: Path, tmp_path: Path) -> Iterator[tuple[str, serve.Service]]:
    db = tmp_path / "intel.db"
    shutil.copy(demo_data / "intel.db", db)
    svc = serve.Service(db, min_score=50)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), serve.handler(svc))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", svc
    httpd.shutdown()
    httpd.server_close()


def get(url: str, method: str = "GET") -> tuple[int, str, str]:
    request = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(request) as r:
            return r.status, r.headers["Content-Type"], r.read().decode()
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, exc.headers["Content-Type"], exc.read().decode()


def test_routes(service: tuple[str, serve.Service]) -> None:
    base, _ = service
    status, _, body = get(base + "/")
    assert status == 200 and "/v1/lookup?value=..." in json.loads(body)["routes"]
    status, _, body = get(base + "/health")
    assert json.loads(body)["last_snapshot"] == "2026-12-02T06:00:00Z"
    status, ctype, body = get(base + "/metrics")
    assert ctype.startswith("text/plain") and 'intelagg_indicators{type="ipv4",state="listed"}' in body
    assert 'intelagg_source_rows{source="feodo"} 3' in body
    status, _, body = get(base + "/v1/lookup?value=hxxp://login-secure[.]example/verify")
    assert status == 200
    status, _, body = get(base + "/v1/lookup?value=45.95.147.10")
    found = json.loads(body)
    assert found["known"] and {item["source"] for item in found["listings"]} == {"feodo", "threatfox", "et_compromised"}


def test_exports(service: tuple[str, serve.Service]) -> None:
    base, svc = service
    status, ctype, body = get(base + "/v1/export/stix")
    assert status == 200 and ctype.startswith("application/stix+json") and json.loads(body)["type"] == "bundle"
    status, _, body = get(base + "/blocklist/ipv4.txt?min_score=0")
    assert "45.95.147.10" in body.splitlines()
    status, _, body = get(base + "/v1/export/suricata?type=domain")
    assert "login-secure.example" in body and "45.95.147.10" not in body
    first = svc.scored()
    assert svc.scored()[0] is first[0]  # cached until the database changes


def test_errors(service: tuple[str, serve.Service]) -> None:
    base, _ = service
    assert get(base + "/nope")[0] == 404
    assert get(base + "/blocklist/ports.txt")[0] == 404
    assert get(base + "/v1/export/xml")[0] == 404
    assert get(base + "/v1/export/csv?min_score=500")[0] == 400
    assert get(base + "/v1/export/csv?type=port")[0] == 400
    assert get(base + "/v1/export/txt?type=ipv4&type=url")[0] == 400
    assert get(base + "/v1/lookup")[0] == 400
    status, _, body = get(base + "/v1/lookup?value=10.0.0.1")
    assert status == 400 and "non-public address" in body
    assert get(base + "/v1/lookup?value=" + "a" * 3000)[0] == 400
    assert get(base + "/health", method="POST")[0] == 405
    assert get(base + "/" + "x" * 9000)[0] == 414


def test_internal_error(service: tuple[str, serve.Service], monkeypatch: pytest.MonkeyPatch) -> None:
    base, svc = service
    monkeypatch.setattr(svc, "metrics", lambda: 1 / 0)
    status, _, body = get(base + "/metrics")
    assert status == 500 and json.loads(body) == {"error": "internal error"}


def test_updater_runs_and_counts_failures(
    service: tuple[str, serve.Service], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, svc = service
    stop = threading.Event()
    calls = []

    def fake_update(store, data):  # type: ignore[no-untyped-def]
        calls.append(data)
        stop.set()
        return [(fetch.FetchResult("cins", "error", message="HTTP 500"), None),
                (fetch.FetchResult("feodo", "new"), pipeline.IngestResult("feodo", "ingested"))]  # fmt: skip

    monkeypatch.setattr(pipeline, "update", fake_update)
    serve.updater(svc, tmp_path, 3600, stop)
    assert calls == [tmp_path] and svc.updates["runs"] == 1 and svc.updates["failures"] == 1

    def broken(store, data):  # type: ignore[no-untyped-def]
        stop.set()
        raise RuntimeError("disk full")

    stop.clear()
    monkeypatch.setattr(pipeline, "update", broken)
    serve.updater(svc, tmp_path, 3600, stop)
    assert svc.updates["failures"] == 2
