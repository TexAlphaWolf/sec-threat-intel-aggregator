"""A small read-only HTTP service: blocklists and exports for firewalls, DNS servers and IDSs to pull, a lookup for
analysts, Prometheus metrics, and optionally a background thread that updates the feeds on a schedule.

    GET /health                          {"status": "ok", ...}
    GET /metrics                         Prometheus text format
    GET /v1/lookup?value=hxxp://evil[.]example/x
    GET /v1/export/<format>?min_score=50&type=ipv4&type=cidr
    GET /blocklist/<type>.txt?min_score=50

Only GET is answered; the database is opened read-only; inputs are length-limited and every answer is JSON or plain
text, never HTML built from a request. Scores are computed once per database change (or per hour, as they decay)
and cached.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from intelagg import __version__, export, pipeline
from intelagg.model import TYPES
from intelagg.normalize import Rejected, detect
from intelagg.score import Scored, Scorer
from intelagg.store import Store, iso

log = logging.getLogger("intelagg.serve")
MAX_VALUE = 2048
CONTENT_TYPES = {
    "stix": "application/stix+json;version=2.1",
    "csv": "text/csv; charset=utf-8",
    "jsonl": "application/x-ndjson",
}


class Service:
    def __init__(self, db: Path, *, min_score: int = 50) -> None:
        self.db = db
        self.min_score = min_score
        self._lock = threading.Lock()
        self._cache: tuple[tuple[Any, ...], list[Scored], datetime] | None = None
        self.updates = {"runs": 0, "failures": 0, "last_success": 0.0}

    def _store(self) -> Store:
        return Store(self.db, readonly=True)

    def scored(self) -> tuple[list[Scored], datetime]:
        with self._store() as store:
            version = store.db.execute("SELECT COUNT(*), MAX(observed_at) FROM snapshot").fetchone()
            now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
            key = (*version, now)
            with self._lock:
                if self._cache is None or self._cache[0] != key:
                    self._cache = (key, Scorer(store, now).all(), now)
                return self._cache[1], self._cache[2]

    def lookup(self, raw: str) -> dict[str, Any]:
        itype, value = detect(raw)
        with self._store() as store:
            now = datetime.now(UTC).replace(microsecond=0)
            scorer = Scorer(store, now)
            found = list(store.listings(itype=itype, value=value))
            listings = found[0][2] if found else []
            result = export.as_dict(scorer.one(itype, value, listings))
            result["listings"] = [
                {
                    "source": item.source,
                    "listed_now": item.listed,
                    "first_listed": iso(item.observed_first),
                    "last_listed": iso(item.observed_last),
                    "reported_first_seen": iso(item.reported_first),
                    "confidence": item.confidence,
                    "malware": item.malware,
                    "reference": item.reference,
                }
                for item in listings
            ]
            result["known"] = bool(listings)
            return result

    def metrics(self) -> str:
        lines = [
            "# HELP intelagg_indicators Indicators in the database, by type and whether some feed lists them now.",
            "# TYPE intelagg_indicators gauge",
        ]
        with self._store() as store:
            for itype, counts in sorted(store.counts().items()):
                for state, value in sorted(counts.items()):
                    lines.append(f'intelagg_indicators{{type="{itype}",state="{state}"}} {value}')
            latest = {s.source: s for s in store.snapshots()}
        gauges = (
            ("rows", "Rows in the feed's latest file.", lambda s: s.rows),
            ("accepted", "Rows accepted from the feed's latest file.", lambda s: s.accepted),
            ("unique", "Distinct indicators in the feed's latest file.", lambda s: s.unique_values),
            ("last_snapshot_timestamp_seconds", "When the feed was last checked.",
             lambda s: int(datetime.strptime(s.observed_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp())),
        )  # fmt: skip
        for name, help_text, get in gauges:
            lines += [f"# HELP intelagg_source_{name} {help_text}", f"# TYPE intelagg_source_{name} gauge"]
            lines += [f'intelagg_source_{name}{{source="{src}"}} {get(s)}' for src, s in sorted(latest.items())]
        lines += [
            "# HELP intelagg_update_runs_total Scheduled updates run by this process.",
            "# TYPE intelagg_update_runs_total counter",
            f"intelagg_update_runs_total {self.updates['runs']}",
            "# HELP intelagg_update_failures_total Feeds that failed in scheduled updates.",
            "# TYPE intelagg_update_failures_total counter",
            f"intelagg_update_failures_total {self.updates['failures']}",
        ]
        return "\n".join(lines) + "\n"


def _int(params: dict[str, list[str]], name: str, default: int) -> int:
    values = params.get(name)
    if not values:
        return default
    value = int(values[0])
    if not 0 <= value <= 100:
        raise ValueError(f"{name} must be between 0 and 100")
    return value


def handler(service: Service) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = f"intelagg/{__version__}"
        sys_version = ""

        def log_message(self, format: str, *args: object) -> None:
            message = (format % args).replace("\r", "\\r").replace("\n", "\\n")
            log.info("%s %s", self.address_string(), message)

        def _send(self, status: int, body: str, content_type: str = "application/json") -> None:
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _error(self, status: HTTPStatus, message: str) -> None:
            self._send(status, json.dumps({"error": message}) + "\n")

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            if len(self.path) > 8192:
                self._error(HTTPStatus.REQUEST_URI_TOO_LONG, "request too long")
                return
            params = parse_qs(parts.query)
            path = parts.path.rstrip("/") or "/"
            try:
                self._route(path, params)
            except (ValueError, KeyError) as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc).strip("'\""))
            except Exception:  # a bad database must not take the service down
                log.exception("request failed")
                self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "internal error")

        def _route(self, path: str, params: dict[str, list[str]]) -> None:
            if path == "/":
                routes = ["/health", "/metrics", "/v1/lookup?value=...", *(f"/v1/export/{f}" for f in export.FORMATS),
                          *(f"/blocklist/{t}.txt" for t in TYPES)]  # fmt: skip
                self._send(
                    HTTPStatus.OK,
                    json.dumps({"service": "intelagg", "version": __version__, "routes": routes}, indent=1) + "\n",
                )
            elif path == "/health":
                with service._store() as store:
                    last = store.db.execute("SELECT MAX(observed_at) FROM snapshot").fetchone()[0]
                self._send(
                    HTTPStatus.OK, json.dumps({"status": "ok", "version": __version__, "last_snapshot": last}) + "\n"
                )
            elif path == "/metrics":
                self._send(HTTPStatus.OK, service.metrics(), "text/plain; version=0.0.4; charset=utf-8")
            elif path == "/v1/lookup":
                raw = (params.get("value") or [""])[0]
                if not raw or len(raw) > MAX_VALUE:
                    raise ValueError(f"give ?value= (at most {MAX_VALUE} characters)")
                try:
                    result = service.lookup(raw)
                except Rejected as exc:
                    raise ValueError(f"not an indicator: {exc.reason}") from None
                self._send(HTTPStatus.OK, json.dumps(result, indent=1) + "\n")
            elif path.startswith("/v1/export/"):
                self._export(path.removeprefix("/v1/export/"), params, None)
            elif path.startswith("/blocklist/") and path.endswith(".txt"):
                itype = path.removeprefix("/blocklist/").removesuffix(".txt")
                if itype not in TYPES:
                    self._error(HTTPStatus.NOT_FOUND, f"no blocklist for {itype!r}; types: {', '.join(TYPES)}")
                    return
                self._export("txt", params, [itype])
            else:
                self._error(HTTPStatus.NOT_FOUND, "not found; see / for the routes")

        def _export(self, fmt: str, params: dict[str, list[str]], types: list[str] | None) -> None:
            if fmt not in export.FORMATS:
                self._error(HTTPStatus.NOT_FOUND, f"unknown format; formats: {', '.join(export.FORMATS)}")
                return
            min_score = _int(params, "min_score", service.min_score)
            wanted = types or params.get("type") or list(export.DEFAULT_TYPES.get(fmt, TYPES))
            unknown = set(wanted) - set(TYPES)
            if unknown:
                raise ValueError(f"unknown type(s): {', '.join(sorted(unknown))}")
            if fmt == "txt" and len(wanted) != 1:
                raise ValueError("a txt export takes exactly one type (or use /blocklist/<type>.txt)")
            items, now = service.scored()
            chosen = export.select(items, min_score=min_score, types=wanted, blocklist=fmt in export.BLOCKLIST_FORMATS)
            body = export.render(fmt, chosen, now, min_score=min_score)
            self._send(HTTPStatus.OK, body, CONTENT_TYPES.get(fmt, "text/plain; charset=utf-8"))

        def do_POST(self) -> None:
            self._error(HTTPStatus.METHOD_NOT_ALLOWED, "read-only service")

        do_PUT = do_DELETE = do_PATCH = do_POST

    return Handler


def updater(service: Service, data: Path, every: int, stop: threading.Event) -> None:
    """Update all feeds every `every` seconds, in this process, with its own writable connection."""
    while not stop.is_set():
        try:
            with Store(service.db) as store:
                results = pipeline.update(store, data)
            service.updates["runs"] += 1
            service.updates["failures"] += sum(
                1 for f, i in results if f.status == "error" or (i is not None and i.status == "failed")
            )
            service.updates["last_success"] = time.time()
            for f, i in results:
                log.info(
                    "update %s: %s %s",
                    f.source,
                    f.status,
                    (i.status if i else "") + (" " + f.message if f.message else ""),
                )
        except Exception:
            log.exception("scheduled update failed")
            service.updates["failures"] += 1
        stop.wait(every)


def serve(db: Path, *, host: str, port: int, min_score: int, data: Path | None, every: int) -> None:
    Store(db).close()  # create the schema if the database is new
    service = Service(db, min_score=min_score)
    stop = threading.Event()
    if data is not None and every > 0:
        threading.Thread(target=updater, args=(service, data, every, stop), daemon=True, name="updater").start()
    server = ThreadingHTTPServer((host, port), handler(service))
    log.info("intelagg %s listening on http://%s:%d", __version__, host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("stopped by the user")  # Ctrl+C is the normal way to stop the service in a terminal
    finally:
        stop.set()
        server.server_close()
