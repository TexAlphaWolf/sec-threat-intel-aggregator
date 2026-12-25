"""A small, made-up copy of every feed, in each feed's real file format, for the tests and the Docker end-to-end run.

Two snapshots a day apart: Feodo Tracker drops one C2 server and adds another, URLhaus adds two URLs, the other feeds
publish the same file again. Domains use the reserved `.example` and `.test` names. The values are chosen so every
path is exercised: overlaps across feeds, the same URL spelled differently, private and invalid addresses, the hash
of an empty file, a ThreatFox type that is not supported, an address inside a DROP netblock, a domain under a popular
(allowlisted) domain, Tor exits, KEV entries with and without EPSS scores.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from intelagg.fetch import STAMP

DAY1 = datetime(2026, 12, 1, 6, 0, tzinfo=UTC)
DAY2 = DAY1 + timedelta(days=1)
THREATFOX_COLUMNS = [
    "first_seen_utc",
    "ioc_id",
    "ioc_value",
    "ioc_type",
    "threat_type",
    "fk_malware",
    "malware_alias",
    "malware_printable",
    "last_seen_utc",
    "confidence_level",
    "is_compromised",
    "reference",
    "tags",
    "anonymous",
    "reporter",
]
BAZAAR_COLUMNS = [
    "first_seen_utc",
    "sha256_hash",
    "md5_hash",
    "sha1_hash",
    "reporter",
    "file_name",
    "file_type_guess",
    "mime_type",
    "signature",
    "clamav",
    "vtpercent",
    "imphash",
    "ssdeep",
    "tlsh",
]
THREATFOX_HEADER = "# " + ",".join(f'"{c}"' for c in THREATFOX_COLUMNS)
BAZAAR_HEADER = "# " + ",".join(f'"{c}"' for c in BAZAAR_COLUMNS)


def _hashes(n: int) -> tuple[str, str, str]:
    content = f"demo malware sample {n}".encode()
    return hashlib.sha256(content).hexdigest(), hashlib.md5(content).hexdigest(), hashlib.sha1(content).hexdigest()


def _q(*values: object) -> str:
    return ", ".join(f'"{v}"' for v in values)


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def urlhaus(day: datetime, second: bool) -> bytes:
    rows = [
        ("3000001", "2026-11-30 22:10:05", "http://45.95.147.10/bins/mozi.m", "online", "elf,Mozi"),
        (
            "3000002",
            "2026-11-30 23:01:44",
            "https://drive.popular.example/uc?id=1AbC&export=download",
            "online",
            "exe,AgentTesla",
        ),
        ("3000003", "2026-11-29 08:12:00", "http://malware-cdn.test/payload%2eexe", "offline", "exe"),
        ("3000004", "2026-11-29 09:00:00", "http://10.0.0.5/x.sh", "offline", "sh"),
        ("3000005", "2026-11-28 17:30:00", "hxxp://dropper.test/a/../b/loader.ps1", "online", "ps1"),
    ]
    if second:
        rows += [
            ("3000006", "2026-12-01 20:00:00", "http://91.92.240.18/arm7", "online", "elf,mirai"),
            ("3000007", "2026-12-01 21:00:00", "http://new-dropper.test/stage2.bin", "online", ""),
        ]
    lines = [
        "################################################################",
        "# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #",
        f"# Last updated: {_stamp(day - timedelta(minutes=5))} (UTC)                      #",
        "#                                                              #",
        "# Terms Of Use: https://urlhaus.abuse.ch/api/                  #",
        "################################################################",
        "#",
        "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter",
    ]
    for rid, added, url, status, tags in rows:
        last = _stamp(day - timedelta(hours=1)) if status == "online" else ""
        lines.append(
            ",".join(
                f'"{v}"'
                for v in (
                    rid,
                    added,
                    url,
                    status,
                    last,
                    "malware_download",
                    tags,
                    f"https://urlhaus.abuse.ch/url/{rid}/",
                    "demo",
                )
            )
        )
    return ("\n".join(lines) + "\n").encode()


def threatfox(day: datetime) -> bytes:
    s1 = _hashes(1)
    rows = [
        (
            "2026-11-30 10:00:00",
            "1500001",
            "45.95.147.10:443",
            "ip:port",
            "botnet_cc",
            "win.cobalt_strike",
            "Cobalt Strike",
            "100",
            "c2,CobaltStrike",
        ),
        (
            "2026-11-30 11:00:00",
            "1500002",
            "45.95.147.10:8080",
            "ip:port",
            "botnet_cc",
            "win.cobalt_strike",
            "Cobalt Strike",
            "75",
            "c2",
        ),
        (
            "2026-11-30 12:00:00",
            "1500003",
            "HTTP://45.95.147.10:80/bins/./mozi.m",
            "url",
            "payload_delivery",
            "elf.mozi",
            "Mozi",
            "50",
            "elf",
        ),
        (
            "2026-11-30 13:00:00",
            "1500004",
            "login-secure.example",
            "domain",
            "botnet_cc",
            "win.remcos",
            "Remcos",
            "75",
            "remcos",
        ),
        (
            "2026-11-30 14:00:00",
            "1500005",
            "cdn.popular.example",
            "domain",
            "payload_delivery",
            "unknown",
            "Unknown malware",
            "25",
            "",
        ),
        (
            "2026-11-30 15:00:00",
            "1500006",
            s1[0],
            "sha256_hash",
            "payload",
            "win.agent_tesla",
            "Agent Tesla",
            "100",
            "exe",
        ),
        (
            "2026-11-30 16:00:00",
            "1500007",
            "0" * 96,
            "sha3_384_hash",
            "payload",
            "win.agent_tesla",
            "Agent Tesla",
            "100",
            "",
        ),
        (
            "2026-11-30 17:00:00",
            "1500008",
            "[2a0d:5600:24::5]:443",
            "ip:port",
            "botnet_cc",
            "win.sliver",
            "Sliver",
            "100",
            "c2",
        ),
        ("2026-11-30 18:00:00", "1500009", "172.16.4.4:4444", "ip:port", "botnet_cc", "win.njrat", "NjRAT", "100", ""),
    ]
    lines = [
        "################################################################",
        "# ThreatFox IOCs: recent IOCs (last 48 hours)                   #",
        f"# Last updated: {_stamp(day - timedelta(minutes=10))} UTC                    #",
        "#                                                              #",
        "# Terms of use: https://threatfox.abuse.ch/faq/#tos            #",
        "################################################################",
        "#",
        THREATFOX_HEADER,
    ]
    for first, iid, value, itype, threat, fk, printable, conf, tags in rows:
        compromised = "True" if value == "cdn.popular.example" else "False"
        lines.append(
            _q(
                first,
                iid,
                value,
                itype,
                threat,
                fk,
                "None",
                printable,
                "",
                conf,
                compromised,
                "None",
                tags,
                "0",
                "demo",
            )
        )
    return ("\n".join(lines) + "\n").encode()


def bazaar(day: datetime) -> bytes:
    lines = [
        "################################################################",
        "# MalwareBazaar recent malware samples (last 48 hours)          #",
        f"# Last updated: {_stamp(day - timedelta(minutes=3))} UTC                    #",
        "################################################################",
        "#",
        BAZAAR_HEADER,
    ]
    for n, sig, ftype in ((1, "AgentTesla", "exe"), (2, "Formbook", "exe"), (3, "n/a", "zip")):
        sha256, md5, sha1 = _hashes(n)
        lines.append(
            _q(
                "2026-11-30 12:00:00",
                sha256,
                md5,
                sha1,
                "demo",
                f"s{n}.{ftype}",
                ftype,
                "x",
                sig,
                "n/a",
                "n/a",
                "n/a",
                "n/a",
                "n/a",
            )
        )
    empty = hashlib.sha256(b"").hexdigest(), hashlib.md5(b"").hexdigest(), hashlib.sha1(b"").hexdigest()
    lines.append(
        _q("2026-11-30 13:00:00", *empty, "demo", "empty.bin", "unknown", "x", "n/a", "n/a", "n/a", "n/a", "n/a", "n/a")
    )
    return ("\n".join(lines) + "\n").encode()


def feodo(second: bool) -> bytes:
    entries = [
        ("45.95.147.10", 443, "online", "CobaltStrike"),
        ("193.29.13.77", 8443, "online", "QakBot"),
        ("80.94.95.112", 443, "offline", "Pikabot"),
    ]
    if second:
        entries = [e for e in entries if e[0] != "193.29.13.77"] + [("146.70.41.9", 443, "online", "Emotet")]
    doc = [
        {
            "ip_address": ip,
            "port": port,
            "status": status,
            "hostname": None,
            "as_number": 64500,
            "as_name": "DEMO-AS",
            "country": "NL",
            "first_seen": "2026-11-20 10:00:00",
            "last_online": "2026-11-30",
            "malware": malware,
        }
        for ip, port, status, malware in entries
    ]
    return json.dumps(doc, indent=1).encode()


def kev(day: datetime) -> bytes:
    vulns = [
        ("CVE-2024-3400", "Palo Alto Networks", "PAN-OS", "2024-04-12", "Unknown"),
        ("CVE-2023-4966", "Citrix", "NetScaler ADC and NetScaler Gateway", "2023-10-18", "Known"),
        ("CVE-2026-0001", "Demo", "Demo Product", "2026-11-30", "Unknown"),
        ("CVE-24-1", "Broken", "Entry", "2026-11-30", "Unknown"),
    ]
    doc = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": day.strftime("%Y.%m.%d"),
        "dateReleased": day.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "count": len(vulns),
        "vulnerabilities": [
            {
                "cveID": cve,
                "vendorProject": vendor,
                "product": product,
                "vulnerabilityName": f"{vendor} {product} vulnerability",
                "dateAdded": added,
                "shortDescription": "Demo entry.",
                "requiredAction": "Apply mitigations per vendor instructions.",
                "dueDate": added,
                "knownRansomwareCampaignUse": ransomware,
                "notes": "",
                "cwes": [],
            }
            for cve, vendor, product, added, ransomware in vulns
        ],
    }
    return json.dumps(doc, indent=1).encode()


def epss(day: datetime) -> bytes:
    rows = [
        ("CVE-2024-3400", 0.94352, 0.99950),
        ("CVE-2023-4966", 0.94267, 0.99930),
        ("CVE-2021-44228", 0.94400, 0.99990),
        ("CVE-2025-0002", 0.00043, 0.12000),
        ("CVE-2025-0003", 1.5, 0.5),
    ]
    text = f"#model_version:v2025.03.14,score_date:{day:%Y-%m-%d}T00:00:00+0000\ncve,epss,percentile\n"
    text += "".join(f"{c},{e},{p}\n" for c, e, p in rows)
    return gzip.compress(text.encode(), mtime=0)


def spamhaus(v6: bool) -> bytes:
    if v6:
        entries = [{"cidr": "2a0d:5600:24::/48", "sblid": "SBL600001", "rir": "ripencc"}]
    else:
        entries = [
            {"cidr": "5.188.10.0/23", "sblid": "SBL400001", "rir": "ripencc"},
            {"cidr": "77.83.36.0/22", "sblid": "SBL400002", "rir": "ripencc"},
            {"cidr": "192.168.0.0/16", "sblid": "SBL400003", "rir": "arin"},
        ]
    lines = [json.dumps(e) for e in entries]
    lines.append(
        json.dumps(
            {
                "type": "metadata",
                "timestamp": int(DAY1.timestamp()),
                "size": 1000,
                "records": len(entries),
                "copyright": "(c) 2026 The Spamhaus Project SLU",
                "terms": "https://www.spamhaus.org/drop/terms/",
            }
        )
    )
    return ("\n".join(lines) + "\n").encode()


def plain(lines: list[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode()


def tranco() -> bytes:
    names = ["popular.example", "search.example", "video.example", "social.example", "shop.example"]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("top-1m.csv", "".join(f"{i},{n}\r\n" for i, n in enumerate(names, 1)))
    return buffer.getvalue()


def files(day: datetime, second: bool) -> dict[str, tuple[str, bytes]]:
    return {
        "feodo": (".json", feodo(second)),
        "urlhaus": (".csv", urlhaus(day, second)),
        "threatfox": (".csv", threatfox(DAY1)),
        "bazaar": (".csv", bazaar(DAY1)),
        "spamhaus_drop": (".json", spamhaus(False)),
        "spamhaus_drop_v6": (".json", spamhaus(True)),
        "et_compromised": (".txt", plain(["45.95.147.10", "80.94.95.112", "10.1.2.3", "77.83.37.200"])),
        "blocklist_de": (".txt", plain(["185.220.101.5", "5.188.10.7", "999.1.1.1", "2a0d:5600:24::5"])),
        "cins": (".txt", plain(["185.220.101.5", "192.168.1.1", "91.92.240.18"])),
        "openphish": (
            ".txt",
            plain(
                [
                    "https://login-secure.example/verify",
                    "https://LOGIN-SECURE.example:443/verify#top",
                    "https://bank-update.test/signin?next=%2fhome",
                ]
            ),
        ),
        "cisa_kev": (".json", kev(DAY1)),
        "tor_exit": (".txt", plain(["185.220.101.5", "185.220.101.6"])),
        "epss": (".csv.gz", epss(DAY1)),
        "tranco": (".zip", tranco()),
    }


def write(data: Path) -> list[Path]:
    """Two snapshots per source under `data/raw`, as `intelagg fetch` would have stored them."""
    written: list[Path] = []
    for day, second in ((DAY1, False), (DAY2, True)):
        for source, (ext, content) in files(day, second).items():
            folder = data / "raw" / source
            folder.mkdir(parents=True, exist_ok=True)
            path = folder / (day.strftime(STAMP) + ext)
            path.write_bytes(content)
            written.append(path)
    return written
