"""The feeds: where each one lives, what it publishes, how far it is trusted, how often it may be fetched.

The weights are the prior trust given to a listing from each source, set by hand from what each feed is and how it
is curated (documented in docs/method.md). They are a policy, not a measurement: change them in your own copy, and the
scores change with them; the measured overlap and rejection numbers do not depend on them.
"""

from __future__ import annotations

from dataclasses import dataclass

KEY_ENV = "ABUSECH_AUTH_KEY"


@dataclass(frozen=True, slots=True)
class Source:
    name: str
    title: str
    url: str  # `{key}` is replaced by the abuse.ch Auth-Key
    fmt: str  # a parser in parsers.PARSERS, or "epss" / "tranco"
    kind: str  # indicators | context | enrichment | allowlist
    weight: float  # 0..1, prior trust in a listing; 0 for context sources
    min_interval: int  # seconds between two downloads, as the publisher asks
    home: str
    terms: str
    needs_key: bool = False
    tag: str | None = None  # context sources tag the indicators they list instead of scoring them


HOUR = 3600

SOURCES: tuple[Source, ...] = (
    Source(
        "feodo",
        "abuse.ch Feodo Tracker: botnet C2 servers",
        "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        "feodo_json",
        "indicators",
        0.90,
        HOUR,
        "https://feodotracker.abuse.ch/blocklist/",
        "CC0",
    ),
    Source(
        "urlhaus",
        "abuse.ch URLhaus: malware distribution URLs (last 30 days)",
        "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        "urlhaus_csv",
        "indicators",
        0.85,
        HOUR,
        "https://urlhaus.abuse.ch/api/",
        "CC0",
        needs_key=True,
    ),
    Source(
        "threatfox",
        "abuse.ch ThreatFox: IOCs shared by the community (recent additions)",
        "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        "threatfox_csv",
        "indicators",
        0.80,
        HOUR,
        "https://threatfox.abuse.ch/export/",
        "CC0",
        needs_key=True,
    ),
    Source(
        "bazaar",
        "abuse.ch MalwareBazaar: malware sample hashes (last 48 hours)",
        "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        "bazaar_csv",
        "indicators",
        0.90,
        HOUR,
        "https://bazaar.abuse.ch/export/",
        "CC0",
        needs_key=True,
    ),
    Source(
        "spamhaus_drop",
        "Spamhaus DROP: netblocks controlled by criminals (IPv4)",
        "https://www.spamhaus.org/drop/drop_v4.json",
        "spamhaus_drop",
        "indicators",
        0.95,
        HOUR,
        "https://www.spamhaus.org/drop/",
        "free for use with credit to The Spamhaus Project; at most one download per hour",
    ),
    Source(
        "spamhaus_drop_v6",
        "Spamhaus DROP: netblocks controlled by criminals (IPv6)",
        "https://www.spamhaus.org/drop/drop_v6.json",
        "spamhaus_drop",
        "indicators",
        0.95,
        HOUR,
        "https://www.spamhaus.org/drop/",
        "free for use with credit to The Spamhaus Project; at most one download per hour",
    ),
    Source(
        "et_compromised",
        "Proofpoint Emerging Threats: compromised hosts",
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "ip_list",
        "indicators",
        0.60,
        HOUR,
        "https://rules.emergingthreats.net/",
        "free open ruleset data",
    ),
    Source(
        "blocklist_de",
        "blocklist.de: hosts that attacked its sensors in the last 48 hours",
        "https://lists.blocklist.de/lists/all.txt",
        "ip_list",
        "indicators",
        0.50,
        HOUR,
        "https://www.blocklist.de/en/export.html",
        "free",
    ),
    Source(
        "cins",
        "CINS Army: hosts with a poor reputation in the Sentinel IPS network",
        "https://cinsscore.com/list/ci-badguys.txt",
        "ip_list",
        "indicators",
        0.50,
        HOUR,
        "https://cinsscore.com/",
        "free",
    ),
    Source(
        "openphish",
        "OpenPhish community feed: phishing URLs",
        "https://openphish.com/feed.txt",
        "url_list",
        "indicators",
        0.75,
        HOUR,
        "https://openphish.com/",
        "free for non-commercial use",
    ),
    Source(
        "cisa_kev",
        "CISA Known Exploited Vulnerabilities",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "kev_json",
        "indicators",
        0.90,
        HOUR,
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "public domain (U.S. government work)",
    ),
    Source(
        "tor_exit",
        "Tor Project: current exit relays (context, not malicious by itself)",
        "https://check.torproject.org/torbulkexitlist",
        "ip_list",
        "context",
        0.0,
        HOUR,
        "https://check.torproject.org/",
        "public",
        tag="tor-exit",
    ),
    Source(
        "epss",
        "FIRST EPSS: probability that a CVE is exploited in the next 30 days",
        "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        "epss",
        "enrichment",
        0.0,
        24 * HOUR,
        "https://www.first.org/epss/",
        "free, credit FIRST.org",
    ),
    Source(
        "tranco",
        "Tranco: research list of the most popular domains (allowlist)",
        "https://tranco-list.eu/top-1m.csv.zip",
        "tranco",
        "allowlist",
        0.0,
        24 * HOUR,
        "https://tranco-list.eu/",
        "free, cite Le Pochat et al., NDSS 2019",
    ),
)

BY_NAME = {s.name: s for s in SOURCES}

# How fast a listing stops counting once the source no longer lists it, by indicator type (days). Addresses are
# reassigned and cleaned up quickly; a file hash never stops being that file.
HALFLIFE_DAYS = {
    "ipv4": 7.0,
    "ipv6": 7.0,
    "cidr": 30.0,
    "domain": 30.0,
    "url": 14.0,
    "md5": 365.0,
    "sha1": 365.0,
    "sha256": 365.0,
    "cve": 10_000.0,
}


def get(name: str) -> Source:
    try:
        return BY_NAME[name]
    except KeyError:
        raise KeyError(f"unknown source {name!r}; known: {', '.join(BY_NAME)}") from None
