from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from intelagg.score import NetworkIndex, Scorer, score
from intelagg.store import Listing, Store

NOW = datetime(2026, 12, 2, tzinfo=UTC)


def listing(
    source: str, *, listed: bool = True, days_ago: float = 0, confidence: int | None = None, **extra: str
) -> Listing:
    when = NOW - timedelta(days=days_ago)
    return Listing(source, listed, when, when, None, None, confidence, None, None, (), None, dict(extra))


def test_noisy_or_of_independent_sources() -> None:
    assert score("ipv4", "8.8.8.8", [listing("feodo")], NOW).score == 90
    assert score("ipv4", "8.8.8.8", [listing("blocklist_de"), listing("cins")], NOW).score == 75  # 1 - 0.5 * 0.5
    assert score("ipv4", "8.8.8.8", [listing("unknown-source")], NOW).score == 50
    assert score("ipv4", "8.8.8.8", [], NOW).score == 0


def test_confidence_status_and_decay() -> None:
    s = score("domain", "evil.example", [listing("threatfox", confidence=25)], NOW)
    assert s.score == 20 and "x confidence 25%" in s.reasons[0]
    s = score("domain", "hacked.example", [listing("threatfox", confidence=100, is_compromised="True")], NOW)
    assert s.score == 40 and "compromised" in s.tags
    s = score("url", "http://evil.example/", [listing("urlhaus", url_status="offline")], NOW)
    assert s.score == 42 or s.score == 43
    # an address that left Feodo Tracker 7 days ago (the IPv4 half-life) counts half
    s = score("ipv4", "8.8.8.8", [listing("feodo", listed=False, days_ago=7)], NOW)
    assert s.score == 45 and s.sources == [] and "left the list 7 d ago" in s.reasons[0]
    # a hash decays far slower
    assert score("sha256", "a" * 64, [listing("bazaar", listed=False, days_ago=7)], NOW).score == 89


def test_context_drop_epss_allowlist() -> None:
    drop = NetworkIndex(["5.188.10.0/23", "2a0d:5600:24::/48", "5.188.10.0/24"])
    assert len(drop) == 2  # the overlapping /24 is inside the /23
    s = score("ipv4", "5.188.11.200", [listing("blocklist_de"), listing("tor_exit")], NOW, drop=drop)
    assert s.score == 98 and "in-drop-netblock" in s.tags and "tor-exit" in s.tags
    assert s.sources == ["blocklist_de"]
    assert drop.find("5.188.12.1") is None and drop.find("1.1.1.1") is None and drop.find("2a0d:5600:24::9")
    s = score("cve", "CVE-2024-3400", [listing("cisa_kev")], NOW, epss={"CVE-2024-3400": (0.9, 0.999)})
    assert s.score == 99 and s.epss == 0.9 and "EPSS 0.900 (percentile 99.90)" in s.reasons
    allow = {"popular.example"}
    assert score("domain", "cdn.popular.example", [], NOW, allow=allow).allowlisted == "popular.example"
    assert score("domain", "popular.example.evil.test", [], NOW, allow=allow).allowlisted is None
    assert (
        score("url", "https://u:p@drive.popular.example:8443/x", [], NOW, allow=allow).allowlisted == "popular.example"
    )
    assert score("url", "http://[2001:db8::1]/x", [], NOW, allow=allow).allowlisted is None
    assert score("ipv4", "8.8.8.8", [], NOW, allow=allow).allowlisted is None


def test_scorer_on_the_demo(store: Store) -> None:
    from intelagg import demo

    items = {s.value: s for s in Scorer(store, demo.DAY2).all()}
    assert items["45.95.147.10"].score == 99
    assert items["45.95.147.10"].ports == [443]  # one port per listing: the first one a feed gives
    assert items["193.29.13.77"].sources == []  # Feodo Tracker dropped it on day 2
    assert items["185.220.101.6"].score == 0 and items["185.220.101.6"].tags == ["tor-exit"]
    assert items["cdn.popular.example"].allowlisted == "popular.example"
    assert items["CVE-2023-4966"].score == pytest.approx(99, abs=1)
    assert items["77.83.37.200"].tags == ["in-drop-netblock"]
