"""A score from 0 to 100 per indicator, with the reasons that produced it.

Each listing is a piece of evidence with a probability: the source's weight, times ThreatFox's own confidence where
it gives one, halved for an entry the source itself marks offline, and decayed by half every `HALFLIFE_DAYS[type]`
since the source last listed it. Independent pieces of evidence combine like independent chances of being right
(noisy-OR): 1 - (1 - p1)(1 - p2)... Two sources at 0.5 give 0.75; no number of weak sources reaches 1.
"""

from __future__ import annotations

import bisect
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

from intelagg.sources import BY_NAME, HALFLIFE_DAYS
from intelagg.store import Listing, Store

DEFAULT_WEIGHT = 0.5  # a source missing from the catalog (an imported file)
DROP_SOURCES = ("spamhaus_drop", "spamhaus_drop_v6")


class NetworkIndex:
    """Which listed network, if any, contains an address. Sorted ranges and a binary search per address."""

    def __init__(self, networks: list[str]) -> None:
        ranges: dict[int, list[tuple[int, int, str]]] = {4: [], 6: []}
        for text in networks:
            net = ipaddress.ip_network(text)
            ranges[net.version].append((int(net.network_address), int(net.broadcast_address), str(net)))
        self._starts: dict[int, list[int]] = {}
        self._ranges: dict[int, list[tuple[int, int, str]]] = {}
        for version, items in ranges.items():
            items.sort(key=lambda r: (r[0], -r[1]))
            # DROP networks do not overlap; if a list ever does, the widest that starts first is kept.
            kept: list[tuple[int, int, str]] = []
            for item in items:
                if kept and item[0] <= kept[-1][1]:
                    continue
                kept.append(item)
            self._ranges[version] = kept
            self._starts[version] = [start for start, _, _ in kept]

    def __len__(self) -> int:
        return sum(len(r) for r in self._ranges.values())

    def find(self, address: str) -> str | None:
        ip = ipaddress.ip_address(address)
        starts = self._starts[ip.version]
        i = bisect.bisect_right(starts, int(ip)) - 1
        if i >= 0:
            start, end, name = self._ranges[ip.version][i]
            if start <= int(ip) <= end:
                return name
        return None


@dataclass(slots=True)
class Scored:
    type: str
    value: str
    score: int
    sources: list[str]  # sources that list it now
    reasons: list[str]
    tags: list[str] = field(default_factory=list)
    malware: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    first_seen: datetime | None = None  # first time any source was seen listing it
    last_seen: datetime | None = None  # last time any source was seen listing it
    allowlisted: str | None = None  # the popular domain it falls under, if any
    epss: float | None = None
    references: list[str] = field(default_factory=list)


def _families(names: Iterable[str]) -> list[str]:
    """One spelling per malware family: "Cobalt Strike" (ThreatFox) and "CobaltStrike" (Feodo Tracker) are one."""
    seen: dict[str, str] = {}
    for name in sorted(names):
        seen.setdefault(re.sub(r"[^a-z0-9]", "", name.lower()), name)
    return sorted(seen.values())


def _allowlisted(itype: str, value: str, allow: set[str]) -> str | None:
    if not allow or itype not in ("domain", "url"):
        return None
    host = value
    if itype == "url":
        host = value.split("://", 1)[1].split("/", 1)[0].rpartition("@")[2]
        if host.startswith("["):
            return None
        host = host.split(":")[0]
    labels = host.split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        if candidate in allow:
            return candidate
    return None


def score(
    itype: str,
    value: str,
    listings: list[Listing],
    now: datetime,
    *,
    drop: NetworkIndex | None = None,
    epss: dict[str, tuple[float, float]] | None = None,
    allow: set[str] | None = None,
) -> Scored:
    miss = 1.0
    reasons: list[str] = []
    tags: set[str] = set()
    halflife = HALFLIFE_DAYS.get(itype, 30.0)
    for item in listings:
        source = BY_NAME.get(item.source)
        tags.update(item.tags)
        if source is not None and source.kind == "context":
            if item.listed and source.tag:
                tags.add(source.tag)
            continue
        weight = source.weight if source is not None else DEFAULT_WEIGHT
        parts = [f"{item.source} {weight:.2f}"]
        p = weight
        if item.confidence is not None:
            p *= item.confidence / 100
            parts.append(f"x confidence {item.confidence}%")
        status = (item.extra.get("url_status") or item.extra.get("status") or "").lower()
        if status == "offline":
            p *= 0.5
            parts.append("x offline 0.5")
        if item.extra.get("is_compromised", "").lower() == "true":
            # ThreatFox: a legitimate site or server that was compromised; blocking it also blocks its owner
            p *= 0.5
            parts.append("x compromised legitimate resource 0.5")
            tags.add("compromised")
        if item.listed:
            parts.append("(listed now)")
        else:
            days = max(0.0, (now - item.observed_last).total_seconds() / 86400)
            decay = 0.5 ** (days / halflife)
            p *= decay
            parts.append(f"x {decay:.2f} (left the list {days:.0f} d ago)")
        miss *= 1 - p
        reasons.append(" ".join(parts))
    if drop is not None and itype in ("ipv4", "ipv6"):
        network = drop.find(value)
        if network is not None:
            weight = BY_NAME["spamhaus_drop"].weight
            miss *= 1 - weight
            reasons.append(f"inside Spamhaus DROP {network} {weight:.2f}")
            tags.add("in-drop-netblock")
    found_epss = None
    if itype == "cve" and epss:
        pair = epss.get(value)
        if pair is not None:
            found_epss = pair[0]
            miss *= 1 - pair[0]
            reasons.append(f"EPSS {pair[0]:.3f} (percentile {100 * pair[1]:.2f})")
    current = [
        i for i in listings if i.listed and (BY_NAME.get(i.source) is None or BY_NAME[i.source].kind != "context")
    ]
    observed = [i for i in listings if BY_NAME.get(i.source) is None or BY_NAME[i.source].kind != "context"]
    allowed = _allowlisted(itype, value, allow or set())
    if allowed:
        tags.add("popular-domain")
    return Scored(
        type=itype,
        value=value,
        score=round(100 * (1 - miss)),
        sources=sorted({i.source for i in current}),
        reasons=reasons,
        tags=sorted(tags),
        malware=_families(i.malware for i in listings if i.malware),
        ports=sorted({i.port for i in listings if i.port is not None}),
        first_seen=min((i.observed_first for i in observed), default=None),
        last_seen=max((i.observed_last for i in observed), default=None),
        allowlisted=allowed,
        epss=found_epss,
        references=sorted({i.reference for i in listings if i.reference})[:5],
    )


class Scorer:
    """Scores every indicator in a store with the same `now`, DROP index, EPSS table and allowlist."""

    def __init__(self, store: Store, now: datetime) -> None:
        self.store = store
        self.now = now
        self.drop = NetworkIndex(store.networks(DROP_SOURCES))
        self.epss = store.epss()
        self.allow = store.allowlist()

    def one(self, itype: str, value: str, listings: list[Listing]) -> Scored:
        return score(itype, value, listings, self.now, drop=self.drop, epss=self.epss, allow=self.allow)

    def all(self, itype: str | None = None) -> list[Scored]:
        return [self.one(t, v, ls) for t, v, ls in self.store.listings(itype=itype)]
