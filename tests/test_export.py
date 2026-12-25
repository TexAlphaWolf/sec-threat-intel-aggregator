from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import UTC, datetime

import pytest

from intelagg import demo, export
from intelagg.score import Scored, Scorer
from intelagg.store import Store

NOW = datetime(2026, 12, 2, 6, tzinfo=UTC)


@pytest.fixture()
def items(store: Store) -> list[Scored]:
    return Scorer(store, demo.DAY2).all()


def test_select(items: list[Scored]) -> None:
    every = export.select(items, min_score=0, blocklist=False)
    assert "185.220.101.6" not in {s.value for s in every}  # score 0: only a Tor exit
    assert "cdn.popular.example" in {s.value for s in export.select(items, min_score=10, blocklist=False)}
    assert "cdn.popular.example" not in {s.value for s in export.select(items, min_score=10, blocklist=True)}
    types = [s.type for s in every]
    assert types == sorted(types, key=list(export.TYPES).index)
    assert all(s.score >= 90 for s in export.select(items, min_score=90, blocklist=True))


def test_stix(items: list[Scored]) -> None:
    chosen = export.select(items, min_score=0, blocklist=False)
    bundle = json.loads(export.stix(chosen, NOW))
    assert bundle["type"] == "bundle"
    objects = {o["id"]: o for o in bundle["objects"]}
    assert len(objects) == len(chosen) + 1
    for ident in objects:
        assert uuid.UUID(ident.split("--")[1]).version == 4
    assert export.stix(chosen, NOW) == export.stix(chosen, NOW)  # deterministic
    patterns = {o["pattern"] for o in objects.values() if o["type"] == "indicator"}
    assert "[ipv4-addr:value = '45.95.147.10']" in patterns
    assert "[ipv6-addr:value = '2a0d:5600:24::/48']" in patterns
    assert "[ipv4-addr:value = '5.188.10.0/23']" in patterns
    assert any(p.startswith("[file:hashes.'SHA-256' = ") for p in patterns)
    assert any(p.startswith("[file:hashes.MD5 = ") for p in patterns)
    vulns = [o for o in objects.values() if o["type"] == "vulnerability"]
    assert {v["name"] for v in vulns} == {"CVE-2024-3400", "CVE-2023-4966", "CVE-2026-0001"}
    for o in objects.values():
        if o["type"] != "identity":
            assert o["modified"] >= o["created"]


def test_stix_string_escaping() -> None:
    item = Scored("url", "http://evil.example/it's\\x", 90, ["x"], ["r"])
    assert export._pattern(item) == "[url:value = 'http://evil.example/it\\'s\\\\x']"


def test_csv_jsonl_txt(items: list[Scored]) -> None:
    chosen = export.select(items, min_score=50, blocklist=False)
    rows = list(csv.DictReader(io.StringIO(export.table(chosen))))
    assert len(rows) == len(chosen) and rows[0].keys() >= {"type", "value", "score", "reasons"}
    lines = export.jsonl(chosen).splitlines()
    assert json.loads(lines[0])["value"] == chosen[0].value
    assert export.text(chosen[:2]) == f"{chosen[0].value}\n{chosen[1].value}\n"


def test_suricata_ipset_rpz(items: list[Scored]) -> None:
    chosen = export.select(items, min_score=50, types=export.DEFAULT_TYPES["suricata"], blocklist=True)
    rules = export.suricata(chosen, 50).splitlines()
    assert rules[0].startswith("# intelagg")
    sids = [int(r.split("sid:")[1].split(";")[0]) for r in rules[1:]]
    assert len(sids) == len(set(sids)) and min(sids) > export.SID_BASE
    assert any('dns.query; dotprefix; content:".login-secure.example"; nocase; endswith;' in r for r in rules)
    assert any("tls.sni" in r for r in rules)
    sets = export.ipset(chosen).splitlines()
    assert sets[0].startswith("create intelagg-v4 hash:net family inet ")
    assert "add intelagg-v6 2a0d:5600:24::/48 -exist" in sets
    assert "add intelagg-v4 5.188.10.0/23 -exist" in sets
    zone = export.rpz(export.select(items, min_score=50, types=["domain"], blocklist=True), NOW).splitlines()
    assert "login-secure.example CNAME ." in zone and "*.login-secure.example CNAME ." in zone
    assert not any("popular" in line for line in zone)


def test_suricata_rules_stay_under_the_line_limit() -> None:
    many = [Scored("cidr", f"{100 + i // 65536}.{i // 256 % 256}.{i % 256}.0/24", 90, ["x"], []) for i in range(50_000)]
    rules = [r for r in export.suricata(many, 50).splitlines() if r.startswith("alert ip")]
    assert max(len(r.encode()) for r in rules) < 8192  # Suricata cuts a rule line at 16 KiB
    listed = {v for r in rules[::2] for v in r.split("[")[1].split("]")[0].split(",")}
    assert listed == {s.value for s in many}


def test_render_dispatch(items: list[Scored]) -> None:
    for fmt in export.FORMATS:
        assert export.render(fmt, items[:3], NOW, min_score=0)
    with pytest.raises(ValueError, match="unknown format"):
        export.render("xml", items, NOW, min_score=0)
