"""The records every other module passes around."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

# Indicator types, in the order reports list them.
TYPES = ("ipv4", "ipv6", "cidr", "domain", "url", "md5", "sha1", "sha256", "cve")
NETWORK_TYPES = ("ipv4", "ipv6", "cidr")
HASH_TYPES = ("md5", "sha1", "sha256")


@dataclass(slots=True)
class Sighting:
    """One indicator as one source lists it in one snapshot."""

    type: str
    value: str
    source: str
    reported_first_seen: datetime | None = None  # what the source says, if it says
    reported_last_seen: datetime | None = None
    confidence: int | None = None  # 0-100, only ThreatFox gives one
    port: int | None = None
    malware: str | None = None
    tags: tuple[str, ...] = ()
    reference: str | None = None
    extra: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class ParseResult:
    """What a parser made of one downloaded file."""

    source: str
    rows: int = 0  # data rows in the file (comments and headers not counted)
    sightings: list[Sighting] = field(default_factory=list)
    rejected: Counter[str] = field(default_factory=Counter)  # reason -> rows
    examples: dict[str, str] = field(default_factory=dict)  # reason -> first rejected value
    feed_time: datetime | None = None  # when the source says the file was generated

    def reject(self, reason: str, value: str) -> None:
        self.rejected[reason] += 1
        self.examples.setdefault(reason, value[:200])

    @property
    def accepted(self) -> int:
        return self.rows - sum(self.rejected.values())


@dataclass(slots=True)
class EpssScore:
    cve: str
    epss: float  # probability of exploitation activity in the next 30 days
    percentile: float


@dataclass(slots=True)
class EpssTable:
    scores: dict[str, EpssScore] = field(default_factory=dict)
    model_version: str = ""
    score_date: str = ""
    rows: int = 0
    rejected: int = 0
