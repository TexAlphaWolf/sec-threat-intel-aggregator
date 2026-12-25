"""Measure the feeds as stored: what each one published, what was rejected and why, how much they overlap, how
much of them is a popular domain or a Tor exit, how fast they change, what the scores look like, how long it took.

Everything here is computed from the database and the fetch log; nothing is estimated. The figures in the README are
quoted from the JSON this module writes, and `tests/test_docs.py` checks them against it.
"""

from __future__ import annotations

import json
import statistics
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from intelagg import export
from intelagg.score import Scorer
from intelagg.sources import BY_NAME, SOURCES
from intelagg.store import Store, iso, parse_iso

FAMILIES = {
    "ipv4": "address",
    "ipv6": "address",
    "cidr": "network",
    "domain": "domain",
    "url": "url",
    "md5": "hash",
    "sha1": "hash",
    "sha256": "hash",
    "cve": "cve",
}
THRESHOLDS = (30, 50, 70, 90)
EXPORT_MIN_SCORE = 50


def _pct(part: int, whole: int) -> float:
    return round(100 * part / whole, 1) if whole else 0.0


def _listed(store: Store) -> dict[str, dict[str, set[int]]]:
    """source -> family -> indicator ids it lists now."""
    out: dict[str, dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
    sql = "SELECT s.source, i.type, i.id FROM sighting s JOIN indicator i ON i.id = s.indicator WHERE s.listed = 1"
    for source, itype, ident in store.db.execute(sql):
        out[source][FAMILIES[itype]].add(ident)
    return out


def _values(store: Store, ids: set[int]) -> dict[int, tuple[str, str]]:
    found: dict[int, tuple[str, str]] = {}
    for ident, itype, value in store.db.execute("SELECT id, type, value FROM indicator"):
        if ident in ids:
            found[ident] = (itype, value)
    return found


def _fetch_log(data: Path | None) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if data is None or not (data / "fetch-log.jsonl").is_file():
        return out
    for line in (data / "fetch-log.jsonl").read_text(encoding="utf-8").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        item = out.setdefault(entry["source"], {"statuses": Counter(), "bytes": 0, "seconds": 0.0})
        item["statuses"][entry["status"]] += 1
        if entry["status"] == "new":
            item["bytes"] = entry["bytes"]
            item["seconds"] = entry["seconds"]
    for item in out.values():
        item["statuses"] = dict(sorted(item["statuses"].items()))
    return out


def measure(store: Store, data: Path | None = None, now: datetime | None = None) -> dict[str, Any]:
    started = time.monotonic()
    snaps = store.snapshots()
    if not snaps:
        raise ValueError("the database has no snapshots: run `intelagg update` (or `intelagg rebuild`) first")
    now = now or max(parse_iso(s.observed_at) or datetime.min.replace(tzinfo=UTC) for s in snaps)
    by_source: dict[str, list[Any]] = defaultdict(list)
    for s in snaps:
        by_source[s.source].append(s)
    listed = _listed(store)
    fetched = _fetch_log(data)
    meta = store.meta()

    scorer = Scorer(store, now)
    scoring_started = time.monotonic()
    scored = scorer.all()
    scoring_seconds = time.monotonic() - scoring_started
    tor = {s.value for s in scored if "tor-exit" in s.tags}
    allow_rank = {str(v): int(r) for v, r in store.db.execute("SELECT value, rank FROM allowlist")}

    sources: list[dict[str, Any]] = []
    for source in SOURCES:
        history = by_source.get(source.name)
        if source.kind in ("enrichment", "allowlist"):
            if f"{source.name}_sha256" in meta:
                sources.append(
                    {
                        "name": source.name,
                        "title": source.title,
                        "kind": source.kind,
                        "loaded_at": meta.get(f"{source.name}_at"),
                    }
                )
            continue
        if not history:
            continue
        first, last = history[0], history[-1]
        families = listed.get(source.name, {})
        by_type: Counter[str] = Counter()
        for itype, count in store.db.execute(
            "SELECT i.type, COUNT(*) FROM sighting s JOIN indicator i ON i.id = s.indicator "
            "WHERE s.source = ? AND s.listed = 1 GROUP BY i.type",
            (source.name,),
        ):
            by_type[itype] = count
        distinct_files = len({h.sha256 for h in history})
        entry: dict[str, Any] = {
            "name": source.name,
            "title": source.title,
            "kind": source.kind,
            "weight": source.weight,
            "snapshots": len(history),
            "distinct_files": distinct_files,
            "first_observed": first.observed_at,
            "last_observed": last.observed_at,
            "feed_time": last.feed_time,
            "rows": last.rows,
            "accepted": last.accepted,
            "accepted_pct": _pct(last.accepted, last.rows),
            "rejected": dict(sorted(last.rejected.items(), key=lambda kv: (-kv[1], kv[0]))),
            "rejected_examples": last.examples,
            "sightings": last.sightings,
            "unique": last.unique_values,
            "duplicates": last.sightings - last.unique_values,
            "by_type": dict(sorted(by_type.items())),
            "ingest_seconds": last.seconds,
            "download": fetched.get(source.name, {}),
        }
        # reported age of what is listed now: how old the entries are, by the source's own first-seen dates
        ages = [
            (now - reported).total_seconds() / 86400
            for (r,) in store.db.execute(
                "SELECT reported_first FROM sighting WHERE source = ? AND listed = 1 AND reported_first IS NOT NULL",
                (source.name,),
            )
            if (reported := parse_iso(str(r))) is not None
        ]
        if ages:
            entry["reported_age_days"] = {
                "median": round(statistics.median(ages), 1),
                "p90": round(sorted(ages)[int(0.9 * (len(ages) - 1))], 1),
                "max": round(max(ages), 1),
                "with_date": len(ages),
            }
        if distinct_files > 1:
            span = (parse_iso(last.observed_at) or now) - (parse_iso(first.observed_at) or now)
            kept = store.db.execute(
                "SELECT COUNT(*) FROM sighting WHERE source = ? AND listed = 1 AND observed_first = ?",
                (source.name, first.observed_at),
            ).fetchone()[0]
            entry["churn"] = {
                "days": round(span.total_seconds() / 86400, 2),
                "added": sum(h.added for h in history[1:]),
                "removed": sum(h.removed for h in history[1:]),
                "first_unique": first.unique_values,
                "still_listed_from_first": kept,
                "still_listed_pct": _pct(kept, first.unique_values),
            }
        if source.kind == "indicators" and families.get("address"):
            addresses = _values(store, families["address"])
            in_drop = sum(1 for _, v in addresses.values() if scorer.drop.find(v) is not None)
            on_tor = sum(1 for _, v in addresses.values() if v in tor)
            entry["addresses_in_drop"] = in_drop
            entry["addresses_tor_exit"] = on_tor
        if allow_rank and (families.get("domain") or families.get("url")):
            hits: dict[str, int] = {}
            for itype, value in _values(store, families.get("domain", set()) | families.get("url", set())).values():
                popular = scorer.one(itype, value, []).allowlisted
                if popular:
                    hits[popular] = hits.get(popular, 0) + 1
            total = len(families.get("domain", set())) + len(families.get("url", set()))
            entry["popular_domain_hits"] = sum(hits.values())
            entry["popular_domain_pct"] = _pct(sum(hits.values()), total)
            entry["popular_domains_top"] = [
                {"domain": d, "rank": allow_rank[d], "entries": n}
                for d, n in sorted(hits.items(), key=lambda kv: (-kv[1], allow_rank[kv[0]]))[:8]
            ]
        sources.append(entry)

    # overlap between sources, per family, among what each lists now
    overlap: dict[str, list[dict[str, Any]]] = {}
    for family in ("address", "network", "domain", "url", "hash"):
        names = [s.name for s in SOURCES if listed.get(s.name, {}).get(family) and BY_NAME[s.name].kind != "context"]
        pairs = []
        for i, a in enumerate(names):
            for b in names[i + 1 :]:
                sa, sb = listed[a][family], listed[b][family]
                both = len(sa & sb)
                pairs.append(
                    {"a": a, "b": b, "a_size": len(sa), "b_size": len(sb), "both": both,
                     "jaccard": round(both / len(sa | sb), 4) if sa | sb else 0.0}
                )  # fmt: skip
        if pairs:
            overlap[family] = pairs

    current = [s for s in scored if s.sources]
    sources_per: dict[str, Counter[int]] = defaultdict(Counter)
    for item in current:
        sources_per[FAMILIES[item.type]][min(len(item.sources), 3)] += 1
    union = len(current)
    per_source_unique = sum(e["unique"] for e in sources if e.get("kind") == "indicators")
    histogram = Counter(min(s.score // 10, 9) for s in current)
    blocklists = {
        str(t): dict(sorted(Counter(s.type for s in export.select(current, min_score=t, blocklist=True)).items()))
        for t in THRESHOLDS
    }

    epss = store.epss()
    kev = [s for s in current if s.type == "cve"]
    cve_block: dict[str, Any] = {}
    if kev:
        with_epss = [s.epss for s in kev if s.epss is not None]
        all_epss = [e for e, _ in epss.values()]
        cve_block = {
            "kev": len(kev),
            "kev_with_epss": len(with_epss),
            "kev_ransomware": sum(1 for s in kev if "ransomware" in s.tags),
            "epss_model": meta.get("epss_model", ""),
            "epss_date": meta.get("epss_date", ""),
            "epss_cves": len(epss),
        }
        if with_epss and all_epss:
            cve_block.update(
                {
                    "kev_epss_median": round(statistics.median(with_epss), 4),
                    "all_epss_median": round(statistics.median(all_epss), 5),
                    "kev_epss_below_0_1": sum(1 for e in with_epss if e < 0.1),
                    "kev_epss_below_0_1_pct": _pct(sum(1 for e in with_epss if e < 0.1), len(with_epss)),
                    "all_epss_at_least_0_1": sum(1 for e in all_epss if e >= 0.1),
                    "kev_share_of_epss_at_least_0_1_pct": _pct(
                        sum(1 for e in with_epss if e >= 0.1), sum(1 for e in all_epss if e >= 0.1)
                    ),
                    "kev_epss_deciles": [round(statistics.quantiles(with_epss, n=10)[i], 4) for i in range(9)]
                    if len(with_epss) > 1
                    else [],
                    "all_epss_deciles": [round(statistics.quantiles(all_epss, n=10)[i], 5) for i in range(9)]
                    if len(all_epss) > 1
                    else [],
                }
            )

    exports: dict[str, Any] = {}
    for fmt in export.FORMATS:
        started_fmt = time.monotonic()
        chosen = export.select(
            current,
            min_score=EXPORT_MIN_SCORE,
            types=export.DEFAULT_TYPES.get(fmt),
            blocklist=fmt in export.BLOCKLIST_FORMATS,
        )
        if fmt == "txt":
            chosen = [s for s in chosen if s.type in ("ipv4", "ipv6")]
        body = export.render(fmt, chosen, now, min_score=EXPORT_MIN_SCORE)
        exports[fmt] = {
            "indicators": len(chosen),
            "bytes": len(body.encode()),
            "lines": body.count("\n"),
            "seconds": round(time.monotonic() - started_fmt, 3),
        }

    return {
        "now": iso(now),
        "allowlist_size": int(meta.get("allowlist_size", "0")),
        "sources": sources,
        "totals": {
            "sources_with_data": sum(1 for e in sources if e.get("kind") in ("indicators", "context")),
            "rows": sum(e["rows"] for e in sources if e.get("kind") == "indicators"),
            "accepted": sum(e["accepted"] for e in sources if e.get("kind") == "indicators"),
            "per_source_unique": per_source_unique,
            "listed_now": union,
            "cross_source_duplicates": per_source_unique - union,
            "in_two_or_more": sum(1 for s in current if len(s.sources) >= 2),
            "by_type": dict(sorted(Counter(s.type for s in current).items())),
            "unlisted_kept": sum(1 for s in scored if not s.sources and s.score > 0),
        },
        "sources_per_indicator": {f: {str(k): v for k, v in sorted(c.items())} for f, c in sorted(sources_per.items())},
        "overlap": overlap,
        "drop_networks": len(scorer.drop),
        "scores": {"histogram": {f"{10 * k}-{10 * k + 9 if k < 9 else 100}": histogram.get(k, 0) for k in range(10)}},
        "blocklists": blocklists,
        "cve": cve_block,
        "exports": exports,
        "seconds": {
            "ingest": round(sum(e.get("ingest_seconds", 0) for e in sources), 2),
            "download": round(sum(e.get("download", {}).get("seconds", 0) for e in sources), 2),
            "scoring": round(scoring_seconds, 2),
            "measure": round(time.monotonic() - started, 2),
        },
    }
