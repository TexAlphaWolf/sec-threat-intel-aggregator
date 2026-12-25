"""Export the scored indicators in the formats the tools that consume them read.

- `stix`: a STIX 2.1 bundle (indicators with patterns, vulnerabilities for CVEs), checked with the OASIS validator.
- `csv`, `jsonl`: everything, with score, sources, reasons and dates.
- `txt`: a plain list of one type, for firewalls and proxies that read URL or address lists.
- `suricata`: rules for addresses, and for domains in DNS queries and TLS SNI, checked with `suricata -T`.
- `ipset`: `ipset restore` input (one hash:net set for IPv4, one for IPv6).
- `rpz`: a DNS Response Policy Zone that answers NXDOMAIN for each domain and its subdomains, checked with
  `named-checkzone`.

The blocklist formats (txt, suricata, ipset, rpz) leave out domains under a popular (allowlisted) domain: blocking
`cdn.popular.example` because one file on it was bad breaks a site everyone uses. The STIX, CSV and JSON exports keep
them, tagged `popular-domain`, for an analyst to decide.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from collections.abc import Iterable
from datetime import datetime

from intelagg import __version__
from intelagg.model import TYPES
from intelagg.score import Scored
from intelagg.store import iso

FORMATS = ("stix", "csv", "jsonl", "txt", "suricata", "ipset", "rpz")
BLOCKLIST_FORMATS = ("txt", "suricata", "ipset", "rpz")
SID_BASE = 9_100_000  # Suricata's range for local rules is 1000000-1999999 and 9000000+ is unassigned
# Suricata reads a rule from one line of at most 16 KiB (a longer line is cut and the rest parsed as a new, broken
# rule), so the address lists are split to keep every rule well under that.
MAX_LIST = 7000


def select(
    items: Iterable[Scored], *, min_score: int, types: Iterable[str] | None = None, blocklist: bool
) -> list[Scored]:
    wanted = set(types) if types else set(TYPES)
    order = {t: i for i, t in enumerate(TYPES)}
    chosen = [
        s
        for s in items
        if s.type in wanted
        and s.score >= min_score
        and s.score > 0
        and not (blocklist and s.type == "domain" and s.allowlisted)
    ]
    return sorted(chosen, key=lambda s: (order.get(s.type, 99), s.value))


def stix_id(kind: str, name: str) -> str:
    """The same indicator always gets the same id. STIX 2.1 wants version-4 UUIDs for these objects, so the id is a
    hash of the name with the version-4 bits set, rather than a random UUID."""
    digest = hashlib.sha256(f"intelagg:{kind}:{name}".encode()).digest()
    return f"{kind}--{uuid.UUID(bytes=digest[:16], version=4)}"


def _stix_string(text: str) -> str:
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


_PATTERN = {
    "ipv4": "ipv4-addr:value",
    "ipv6": "ipv6-addr:value",
    "domain": "domain-name:value",
    "url": "url:value",
    "md5": "file:hashes.MD5",
    "sha1": "file:hashes.'SHA-1'",
    "sha256": "file:hashes.'SHA-256'",
}


def _pattern(item: Scored) -> str:
    path = _PATTERN.get(item.type)
    if item.type == "cidr":
        path = "ipv6-addr:value" if ":" in item.value else "ipv4-addr:value"
    return f"[{path} = {_stix_string(item.value)}]"


def stix(items: list[Scored], now: datetime) -> str:
    stamp = _stix_time(now)
    identity: dict[str, object] = {
        "type": "identity",
        "spec_version": "2.1",
        "id": stix_id("identity", "intelagg"),
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-01T00:00:00.000Z",
        "name": "intelagg",
        "identity_class": "system",
        "description": f"intelagg {__version__}: aggregated public threat intelligence feeds",
    }
    objects: list[dict[str, object]] = [identity]
    for item in items:
        created = _stix_time(item.first_seen or now)
        modified = _stix_time(item.last_seen or now)
        common: dict[str, object] = {
            "spec_version": "2.1",
            "created_by_ref": identity["id"],
            "created": created,
            "modified": max(created, modified),
            "confidence": item.score,
            "description": "; ".join(item.reasons),
        }
        if item.tags:
            common["labels"] = item.tags
        if item.type == "cve":
            objects.append(
                {
                    "type": "vulnerability",
                    "id": stix_id("vulnerability", item.value),
                    "name": item.value,
                    "external_references": [{"source_name": "cve", "external_id": item.value}],
                    **common,
                }
            )
            continue
        indicator: dict[str, object] = {
            "type": "indicator",
            "id": stix_id("indicator", f"{item.type}:{item.value}"),
            "name": f"{item.type} {item.value}",
            "indicator_types": ["malicious-activity"],
            "pattern": _pattern(item),
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "valid_from": created,
            **common,
        }
        if item.malware:
            indicator["description"] = f"{common['description']}; malware: {', '.join(item.malware)}"
        objects.append(indicator)
    bundle = {"type": "bundle", "id": stix_id("bundle", stamp), "objects": objects}
    return json.dumps(bundle, indent=1, ensure_ascii=False) + "\n"


def _stix_time(moment: datetime) -> str:
    return str(iso(moment)).replace("Z", ".000Z")


def table(items: list[Scored]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        ["type", "value", "score", "sources", "first_seen", "last_seen", "tags", "malware", "ports", "reasons"]
    )
    for s in items:
        writer.writerow(
            [s.type, s.value, s.score, " ".join(s.sources), iso(s.first_seen) or "", iso(s.last_seen) or "",
             " ".join(s.tags), "; ".join(s.malware), " ".join(map(str, s.ports)), "; ".join(s.reasons)]
        )  # fmt: skip
    return buffer.getvalue()


def as_dict(s: Scored) -> dict[str, object]:
    return {
        "type": s.type,
        "value": s.value,
        "score": s.score,
        "sources": s.sources,
        "first_seen": iso(s.first_seen),
        "last_seen": iso(s.last_seen),
        "tags": s.tags,
        "malware": s.malware,
        "ports": s.ports,
        "allowlisted": s.allowlisted,
        "epss": s.epss,
        "reasons": s.reasons,
        "references": s.references,
    }


def jsonl(items: list[Scored]) -> str:
    return "".join(json.dumps(as_dict(s), ensure_ascii=False) + "\n" for s in items)


def text(items: list[Scored]) -> str:
    return "".join(s.value + "\n" for s in items)


def _groups(values: list[str]) -> list[str]:
    groups: list[str] = []
    current: list[str] = []
    size = 0
    for value in values:
        if current and size + len(value) + 1 > MAX_LIST:
            groups.append(",".join(current))
            current, size = [], 0
        current.append(value)
        size += len(value) + 1
    if current:
        groups.append(",".join(current))
    return groups


def suricata(items: list[Scored], min_score: int) -> str:
    lines = [f"# intelagg {__version__}: indicators with score >= {min_score}"]
    sid = SID_BASE
    networks = [s.value for s in items if s.type in ("ipv4", "ipv6", "cidr")]
    for part, group in enumerate(_groups(networks), 1):
        sid += 1
        lines.append(
            f'alert ip $HOME_NET any -> [{group}] any (msg:"intelagg address blocklist part {part}"; '
            f"classtype:trojan-activity; sid:{sid}; rev:1;)"
        )
        sid += 1
        lines.append(
            f'alert ip [{group}] any -> $HOME_NET any (msg:"intelagg address blocklist part {part} inbound"; '
            f"classtype:misc-attack; sid:{sid}; rev:1;)"
        )
    for s in items:
        if s.type != "domain":
            continue
        for proto, buffer in (("dns", "dns.query"), ("tls", "tls.sni")):
            sid += 1
            lines.append(
                f'alert {proto} $HOME_NET any -> any any (msg:"intelagg {proto} {s.value} score {s.score}"; '
                f'{buffer}; dotprefix; content:".{s.value}"; nocase; endswith; '
                f"classtype:trojan-activity; sid:{sid}; rev:1;)"
            )
    return "\n".join(lines) + "\n"


def ipset(items: list[Scored], name: str = "intelagg") -> str:
    v4 = [s.value for s in items if s.type == "ipv4" or (s.type == "cidr" and ":" not in s.value)]
    v6 = [s.value for s in items if s.type == "ipv6" or (s.type == "cidr" and ":" in s.value)]
    lines = [
        f"create {name}-v4 hash:net family inet maxelem {max(65536, 2 * len(v4))} -exist",
        f"create {name}-v6 hash:net family inet6 maxelem {max(65536, 2 * len(v6))} -exist",
    ]
    lines += [f"add {name}-v4 {v} -exist" for v in v4]
    lines += [f"add {name}-v6 {v} -exist" for v in v6]
    return "\n".join(lines) + "\n"


def rpz(items: list[Scored], now: datetime) -> str:
    lines = [
        f"; intelagg {__version__}: response policy zone, generated {iso(now)}",
        "$TTL 300",
        f"@ IN SOA localhost. hostmaster.localhost. ({int(now.timestamp())} 3600 600 86400 300)",
        "@ IN NS localhost.",
    ]
    for s in items:
        if s.type == "domain":
            lines.append(f"{s.value} CNAME .")
            lines.append(f"*.{s.value} CNAME .")
    return "\n".join(lines) + "\n"


def render(fmt: str, items: list[Scored], now: datetime, *, min_score: int) -> str:
    if fmt == "stix":
        return stix(items, now)
    if fmt == "csv":
        return table(items)
    if fmt == "jsonl":
        return jsonl(items)
    if fmt == "txt":
        return text(items)
    if fmt == "suricata":
        return suricata(items, min_score)
    if fmt == "ipset":
        return ipset(items)
    if fmt == "rpz":
        return rpz(items, now)
    raise ValueError(f"unknown format {fmt!r}; known: {', '.join(FORMATS)}")


DEFAULT_TYPES = {
    "ipset": ("ipv4", "ipv6", "cidr"),
    "rpz": ("domain",),
    "suricata": ("ipv4", "ipv6", "cidr", "domain"),
}
