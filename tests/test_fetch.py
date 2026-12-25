from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from intelagg import fetch
from intelagg.sources import BY_NAME, Source

T0 = datetime(2026, 12, 1, 6, tzinfo=UTC)
SECRET = "s3cr3t-key/+="


class Feed(BaseHTTPRequestHandler):
    body = b"8.8.8.8\n"
    etag = '"v1"'
    requests: list[dict[str, str]] = []  # noqa: RUF012

    def log_message(self, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        Feed.requests.append({"path": self.path, **{k: v for k, v in self.headers.items()}})
        if self.path.startswith("/missing"):
            self.send_error(404, "Not Found")
            return
        if self.headers.get("If-None-Match") == Feed.etag and self.path.startswith("/etag"):
            self.send_response(304)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("ETag", Feed.etag)
        self.send_header("Content-Length", str(len(Feed.body)))
        self.end_headers()
        self.wfile.write(Feed.body)


@pytest.fixture()
def server() -> Iterator[str]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Feed)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    Feed.requests = []
    Feed.body = b"8.8.8.8\n"
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def source(url: str, **kw: object) -> Source:
    return replace(BY_NAME["et_compromised"], name="test", url=url, **kw)  # type: ignore[arg-type]


def test_new_then_skipped_then_unchanged(server: str, tmp_path: Path) -> None:
    s = source(server + "/list.txt")
    r = fetch.fetch(s, tmp_path, now=T0, key="")
    assert (r.status, r.bytes) == ("new", 8)
    assert Path(str(r.file)).name == "20261201T060000Z.txt"
    assert Feed.requests[0]["User-Agent"].startswith("intelagg/")
    r = fetch.fetch(s, tmp_path, now=T0 + timedelta(minutes=10), key="")
    assert r.status == "skipped" and "10 min ago" in r.message and r.file
    r = fetch.fetch(s, tmp_path, now=T0 + timedelta(hours=2), key="")
    assert r.status == "unchanged" and r.file and Path(r.file).name == "20261201T060000Z.txt"
    assert Feed.requests[-1]["If-None-Match"] == '"v1"'
    Feed.body = b"9.9.9.9\n"
    r = fetch.fetch(s, tmp_path, now=T0 + timedelta(hours=3), key="")
    assert r.status == "new" and len(fetch.snapshots(tmp_path, "test")) == 2
    assert fetch.snapshot_time(fetch.snapshots(tmp_path, "test")[-1]) == T0 + timedelta(hours=3)
    r = fetch.fetch(s, tmp_path, now=T0 + timedelta(hours=3, minutes=1), key="", force=True)
    assert r.status == "unchanged"
    log = [json.loads(line) for line in (tmp_path / "fetch-log.jsonl").read_text().splitlines()]
    assert [e["status"] for e in log] == ["new", "skipped", "unchanged", "new", "unchanged"]


def test_not_modified(server: str, tmp_path: Path) -> None:
    s = source(server + "/etag.txt")
    assert fetch.fetch(s, tmp_path, now=T0, key="").status == "new"
    r = fetch.fetch(s, tmp_path, now=T0 + timedelta(hours=2), key="")
    assert r.status == "unchanged" and r.bytes == 0
    assert fetch.read_meta(tmp_path, "test")["checked_at"] == "2026-12-01T08:00:00Z"


def test_the_key_goes_in_the_url_and_nowhere_else(server: str, tmp_path: Path) -> None:
    s = source(server + "/missing/{key}/recent.csv", needs_key=True)
    r = fetch.fetch(s, tmp_path, now=T0, key=SECRET)
    assert r.status == "error" and r.message == "HTTP 404 Not Found (check the Auth-Key)"
    assert Feed.requests[0]["path"] == "/missing/s3cr3t-key%2F%2B%3D/recent.csv"
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert "s3cr3t" not in path.read_text(encoding="utf-8", errors="replace"), path
    s = source("http://127.0.0.1:9/{key}", needs_key=True)
    r = fetch.fetch(s, tmp_path, now=T0, key=SECRET, timeout=2)
    assert r.status == "error" and SECRET not in r.message


def test_without_a_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    r = fetch.fetch(BY_NAME["urlhaus"], tmp_path, now=T0)
    assert r.status == "no-key" and "ABUSECH_AUTH_KEY" in r.message
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "  abc ")
    assert fetch.auth_key() == "abc"


def test_too_large(server: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fetch, "MAX_BYTES", 4)
    r = fetch.fetch(source(server + "/list.txt"), tmp_path, now=T0, key="")
    assert r.status == "error" and "larger than" in r.message
    assert not list((tmp_path / "raw" / "test").glob("*.part"))


def test_helpers(tmp_path: Path) -> None:
    assert fetch.extension(BY_NAME["epss"]) == ".csv.gz"
    assert fetch.extension(BY_NAME["tor_exit"]) == ".txt"
    assert fetch.extension(BY_NAME["tranco"]) == ".csv.zip"
    assert fetch.snapshots(tmp_path, "none") == []
    (tmp_path / "raw" / "x").mkdir(parents=True)
    (tmp_path / "raw" / "x" / "meta.json").write_text("{bad")
    assert fetch.read_meta(tmp_path, "x") == {}
