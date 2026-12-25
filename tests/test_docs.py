"""Every number the README quotes comes from docs/results/measure.json (or validation.txt), and the committed
measure.md is exactly what `intelagg render` makes of the JSON."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from intelagg import report

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "docs" / "results"
README = (ROOT / "README.md").read_text(encoding="utf-8")
M = json.loads((RESULTS / "measure.json").read_text(encoding="utf-8"))
SOURCES = {s["name"]: s for s in M["sources"]}
VALIDATION = (RESULTS / "validation.txt").read_text(encoding="utf-8")


def n(value: int) -> str:
    return f"{value:,}"


def pair(family: str, a: str, b: str) -> dict:  # type: ignore[type-arg]
    return next(p for p in M["overlap"][family] if {p["a"], p["b"]} == {a, b})


def test_measure_md_is_rendered_from_the_json() -> None:
    assert (RESULTS / "measure.md").read_text(encoding="utf-8") == report.render_measure(M)
    assert (ROOT / "docs" / "measure.png").stat().st_size > 50_000


def test_totals() -> None:
    t = M["totals"]
    assert M["now"] == "2026-12-25T09:22:42Z" and "2026-12-25T09:22:42Z" in README
    assert f"**{n(t['rows'])} rows**" in README
    assert f"**{t['rows'] - t['accepted']} rejected**" in README
    rejected = SOURCES["urlhaus"]["rejected"]
    assert rejected == {"non-public address": 5, "invalid top-level domain": 1}
    assert "(5 URLs on private addresses, 1 URL whose host is a\n  truncated address)" in README
    assert f"**{n(t['listed_now'])} distinct indicators**" in README
    assert f"Only **{n(t['in_two_or_more'])}**" in README


@pytest.mark.parametrize(
    ("family", "a", "b", "text"),
    [
        (
            "address",
            "et_compromised",
            "blocklist_de",
            "**{both}** addresses in common, a Jaccard index of\n  **{jaccard}**",
        ),
        ("hash", "threatfox", "bazaar", "ThreatFox and MalwareBazaar share **{both}** hashes"),
        ("url", "urlhaus", "threatfox", "ThreatFox and URLhaus **{both}** URLs"),
    ],
)
def test_overlap(family: str, a: str, b: str, text: str) -> None:
    p = pair(family, a, b)
    assert text.format(both=n(p["both"]), jaccard=f"{100 * p['jaccard']:.2f}%") in README
    if family == "address":  # the largest overlap between address feeds
        assert p["jaccard"] == max(q["jaccard"] for q in M["overlap"]["address"])


def test_popular_domains_drop_and_tor() -> None:
    urlhaus, openphish, threatfox = SOURCES["urlhaus"], SOURCES["openphish"], SOURCES["threatfox"]
    assert f"**{urlhaus['popular_domain_pct']}% of URLhaus is on popular domains**" in README
    assert f"**{n(urlhaus['popular_domain_hits'])}** of its URLs" in README
    top = urlhaus["popular_domains_top"][0]
    assert (
        top["domain"] == "githubusercontent.com"
        and f"**{n(top['entries'])}** of them under `githubusercontent.com`" in README
    )
    assert f"So are **{openphish['popular_domain_pct']}%** of OpenPhish" in README
    assert [d["domain"] for d in openphish["popular_domains_top"][:3]] == ["pages.dev", "vercel.app", "workers.dev"]
    assert M["allowlist_size"] == 10_000 and "Tranco top-10,000 domain" in README
    addresses = threatfox["by_type"]["ipv4"] + threatfox["by_type"].get("ipv6", 0)
    assert f"**{n(threatfox['addresses_in_drop'])}** of ThreatFox's **{n(addresses)}** C2 addresses" in README
    assert f"blocklist.de lists **{SOURCES['blocklist_de']['addresses_tor_exit']}** Tor" in README


def test_churn() -> None:
    cins, bazaar, threatfox, urlhaus = (SOURCES[k]["churn"] for k in ("cins", "bazaar", "threatfox", "urlhaus"))
    assert round(cins["days"] * 24) == 9 and "**In 9 hours**" in README
    assert (
        f"CINS Army replaced **{n(cins['removed'])}** of its **{n(cins['first_unique'])}** addresses (**{cins['still_listed_pct']}%** still listed)"
        in README
    )
    assert f"MalwareBazaar kept\n  **{bazaar['still_listed_pct']}%**" in README
    assert f"ThreatFox **{threatfox['still_listed_pct']}%**" in README
    assert f"URLhaus kept **{urlhaus['still_listed_pct']}%** and added **{n(urlhaus['added'])}** URLs" in README


def test_kev_and_epss() -> None:
    c = M["cve"]
    assert f"the median EPSS of the **{n(c['kev'])}** KEV entries is **{c['kev_epss_median']}**" in README
    assert f"against **{c['all_epss_median']}** for all\n  **{n(c['epss_cves'])}** scored CVEs" in README
    assert f"**{c['kev_epss_below_0_1']}** KEV entries (**{c['kev_epss_below_0_1_pct']}%**)" in README
    assert (
        f"KEV holds only **{c['kev_share_of_epss_at_least_0_1_pct']}%** of\n  the **{n(c['all_epss_at_least_0_1'])}** CVEs"
        in README
    )


def test_blocklists_validation_and_time() -> None:
    b = M["blocklists"]["50"]
    assert (
        f"**{n(b['ipv4'])}** IPv4 and **{n(b['ipv6'])}** IPv6 addresses, **{n(b['cidr'])}** networks, **{n(b['domain'])}**\n  domains, **{n(b['url'])}** URLs"
        in README
    )
    assert "STIX (stix2-validator 3.3.2 --strict): [+] STIX JSON: Valid" in VALIDATION
    assert "This is Suricata version 8.0.9 RELEASE exit code 0" in VALIDATION and "rules: 650" in VALIDATION
    assert "Suricata 8.0.9" in README and "**650** rules loaded, exit code 0" in README
    assert (
        "RPZ (named-checkzone, BIND 9.20): zone rpz.intelagg/IN: loaded serial" in VALIDATION
        and VALIDATION.rstrip().endswith("OK")
    )
    s = M["seconds"]
    assert f"downloading took **{s['download']} s**" in README
    download = SOURCES["urlhaus"]["download"]
    assert f"(URLhaus, {download['bytes'] / 1e6:.1f} MB, **{download['seconds']:.1f} s** of it)" in README
    assert (
        f"parsing and storing **{s['ingest']} s**" in README
        and f"scoring every indicator **{s['scoring']} s**" in README
    )
