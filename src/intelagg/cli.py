"""Command line: intelagg update | export | lookup | serve | measure | ...

Exit codes: 0 done; 1 done, but at least one feed failed (download error or unexpected format); 2 bad usage or
missing input.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from intelagg import __version__, demo, export, measure, pipeline, report
from intelagg.fetch import FetchResult, auth_key, fetch
from intelagg.model import TYPES
from intelagg.normalize import Rejected, detect
from intelagg.score import Scorer
from intelagg.sources import KEY_ENV, SOURCES
from intelagg.store import Store, iso


def _now(text: str | None) -> datetime:
    if not text:
        return datetime.now(UTC).replace(microsecond=0)
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)


def _paths(args: argparse.Namespace) -> tuple[Path, Path]:
    data = Path(args.data)
    return data, Path(args.db) if args.db else data / "intel.db"


def _write(text: str, out: str | None) -> None:
    if out in (None, "-"):
        sys.stdout.write(text)
        return
    path = Path(str(out))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def cmd_sources(args: argparse.Namespace) -> int:
    has_key = auth_key() is not None
    for s in SOURCES:
        key = (" (key set)" if has_key else f" (needs {KEY_ENV})") if s.needs_key else ""
        print(f"{s.name:<17} {s.kind:<11} weight {s.weight:.2f}  {s.title}{key}")
    return 0


def _report_update(results: list[tuple[FetchResult, pipeline.IngestResult | None]]) -> int:
    failed = 0
    for f, i in results:
        line = f"{f.source:<17} download {f.status}" + (f" ({f.message})" if f.message else "")
        if i is not None:
            line += f"; {i.status}"
            if i.stats is not None and i.status == "ingested":
                s = i.stats
                line += f": {s.rows:,} rows, {s.unique_values:,} indicators, {sum(s.rejected.values()):,} rejected, +{s.added:,} -{s.removed:,}"
            elif i.message:
                line += f": {i.message}"
        failed += f.status == "error" or (i is not None and i.status == "failed")
        print(line)
    return 1 if failed else 0


def cmd_update(args: argparse.Namespace) -> int:
    data, db = _paths(args)
    with Store(db) as store:
        return _report_update(list(pipeline.update(store, data, args.source, force=args.force)))


def cmd_fetch(args: argparse.Namespace) -> int:
    data, _ = _paths(args)
    failed = 0
    for source in pipeline.selected(args.source):
        r = fetch(source, data, force=args.force)
        print(
            f"{r.source:<17} {r.status}{' ' + r.message if r.message else ''}{f' ({r.bytes:,} bytes)' if r.bytes else ''}"
        )
        failed += r.status == "error"
    return 1 if failed else 0


def cmd_rebuild(args: argparse.Namespace) -> int:
    data, db = _paths(args)
    if db.exists() and not args.keep:
        for suffix in ("", "-wal", "-shm"):
            Path(str(db) + suffix).unlink(missing_ok=True)
    failed = 0
    with Store(db) as store:
        for r in pipeline.rebuild(store, data, args.source):
            extra = ""
            if r.stats is not None and r.status == "ingested":
                extra = f": {r.stats.rows:,} rows, {r.stats.unique_values:,} indicators, +{r.stats.added:,} -{r.stats.removed:,}"
            elif r.message:
                extra = f": {r.message}"
            failed += r.status == "failed"
            print(f"{r.source:<17} {r.status}{extra}")
    return 1 if failed else 0


def cmd_ingest(args: argparse.Namespace) -> int:
    _, db = _paths(args)
    source = pipeline.selected([args.source])[0]
    path = Path(args.file)
    if not path.is_file():
        print(f"intelagg: no such file: {path}", file=sys.stderr)
        return 2
    with Store(db) as store:
        r = pipeline.ingest_file(store, source, path, _now(args.now))
    print(f"{r.source}: {r.status}{': ' + r.message if r.message else ''}")
    return 1 if r.status == "failed" else 0


def cmd_export(args: argparse.Namespace) -> int:
    _, db = _paths(args)
    types = args.type or list(export.DEFAULT_TYPES.get(args.format, ())) or None
    if args.format == "txt" and (not types or len(types) != 1):
        print("intelagg: a txt export takes exactly one --type", file=sys.stderr)
        return 2
    now = _now(args.now)
    with Store(db, readonly=True) as store:
        items = Scorer(store, now).all()
    chosen = export.select(
        items, min_score=args.min_score, types=types, blocklist=args.format in export.BLOCKLIST_FORMATS
    )
    _write(export.render(args.format, chosen, now, min_score=args.min_score), args.out)
    if args.out not in (None, "-"):
        print(f"{len(chosen):,} indicators -> {args.out}")
    return 0


def cmd_lookup(args: argparse.Namespace) -> int:
    _, db = _paths(args)
    try:
        itype, value = detect(args.value)
    except Rejected as exc:
        print(f"intelagg: not an indicator: {exc.reason}", file=sys.stderr)
        return 2
    now = _now(args.now)
    with Store(db, readonly=True) as store:
        found = list(store.listings(itype=itype, value=value))
        scored = Scorer(store, now).one(itype, value, found[0][2] if found else [])
    if args.json:
        print(json.dumps(export.as_dict(scored), indent=1))
        return 0
    print(f"{itype} {value}: score {scored.score}" + ("" if found else " (not in any feed)"))
    for reason in scored.reasons:
        print(f"  {reason}")
    if scored.tags:
        print(f"  tags: {', '.join(scored.tags)}")
    if scored.malware:
        print(f"  malware: {', '.join(scored.malware)}")
    if scored.first_seen:
        print(f"  first listed {iso(scored.first_seen)}, last listed {iso(scored.last_seen)}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from intelagg.serve import serve

    data, db = _paths(args)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    serve(db, host=args.host, port=args.port, min_score=args.min_score, data=data, every=args.update_every)
    return 0


def cmd_measure(args: argparse.Namespace) -> int:
    data, db = _paths(args)
    if not db.is_file():
        print(f"intelagg: no database at {db}; run `intelagg update` first", file=sys.stderr)
        return 2
    with Store(db, readonly=True) as store:
        m = measure.measure(store, data, _now(args.now) if args.now else None)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "measure.json").write_text(
        json.dumps(m, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    (out / "measure.md").write_text(report.render_measure(m), encoding="utf-8", newline="\n")
    report.figure(m, out / "measure.png")
    t = m["totals"]
    print(
        f"{t['sources_with_data']} feeds, {t['rows']:,} rows, {t['accepted']:,} accepted, "
        f"{t['listed_now']:,} indicators listed now ({t['in_two_or_more']:,} by two feeds or more) -> {out}"
    )
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    m = json.loads(Path(args.json).read_text(encoding="utf-8-sig"))
    _write(report.render_measure(m), args.out)
    if args.figure:
        report.figure(m, Path(args.figure))
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    data = Path(args.dir)
    written = demo.write(data)
    print(
        f"{len(written)} demo snapshots (2 per feed, {demo.DAY1:%Y-%m-%d} and {demo.DAY2:%Y-%m-%d}) -> {data / 'raw'}"
    )
    return 0


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="intelagg", description=__doc__.splitlines()[0])
    top.add_argument("--version", action="version", version=f"intelagg {__version__}")
    top.add_argument(
        "--data", default=os.environ.get("INTELAGG_DATA", "data"), help="data folder (default: data, or $INTELAGG_DATA)"
    )
    top.add_argument("--db", help="database file (default: <data>/intel.db)")
    sub = top.add_subparsers(dest="command", required=True)

    sub.add_parser("sources", help="list the feeds").set_defaults(func=cmd_sources)
    for name, func, text in (
        ("update", cmd_update, "download the feeds that are due and store them"),
        ("fetch", cmd_fetch, "only download"),
    ):
        p = sub.add_parser(name, help=text)
        p.add_argument("--source", action="append", help="only this feed (repeatable)")
        p.add_argument("--force", action="store_true", help="download even if the publisher's interval has not passed")
        p.set_defaults(func=func)
    p = sub.add_parser("rebuild", help="store every downloaded snapshot again, oldest first")
    p.add_argument("--source", action="append")
    p.add_argument("--keep", action="store_true", help="keep the existing database instead of starting a new one")
    p.set_defaults(func=cmd_rebuild)
    p = sub.add_parser("ingest", help="store one local file as a feed's snapshot")
    p.add_argument("--source", required=True)
    p.add_argument("--file", required=True)
    p.add_argument("--now", help="observation time (ISO 8601, default: now)")
    p.set_defaults(func=cmd_ingest)
    p = sub.add_parser("export", help="write a blocklist or an export")
    p.add_argument("--format", "-f", choices=export.FORMATS, required=True)
    p.add_argument("--type", "-t", action="append", choices=list(TYPES), help="indicator type (repeatable)")
    p.add_argument("--min-score", type=int, default=50)
    p.add_argument("--out", "-o", help="file (default: standard output)")
    p.add_argument("--now", help="score as of this time (ISO 8601)")
    p.set_defaults(func=cmd_export)
    p = sub.add_parser("lookup", help="what the feeds say about one value")
    p.add_argument("value")
    p.add_argument("--json", action="store_true")
    p.add_argument("--now")
    p.set_defaults(func=cmd_lookup)
    p = sub.add_parser("serve", help="HTTP service: blocklists, exports, lookup, metrics")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--min-score", type=int, default=50)
    p.add_argument(
        "--update-every", type=int, default=0, metavar="SECONDS", help="also update the feeds on this schedule"
    )
    p.set_defaults(func=cmd_serve)
    p = sub.add_parser("measure", help="measure the stored feeds (JSON, Markdown, PNG)")
    p.add_argument("--out", default="results")
    p.add_argument("--now")
    p.set_defaults(func=cmd_measure)
    p = sub.add_parser("render", help="rebuild measure.md (and the figure) from measure.json")
    p.add_argument("json")
    p.add_argument("--out", "-o")
    p.add_argument("--figure")
    p.set_defaults(func=cmd_render)
    p = sub.add_parser("demo", help="write a made-up copy of every feed, for trying the tool offline")
    p.add_argument("dir")
    p.set_defaults(func=cmd_demo)
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        code: int = args.func(args)
    except KeyError as exc:
        print(f"intelagg: {exc.args[0]}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"intelagg: {exc}", file=sys.stderr)
        return 2
    return code
