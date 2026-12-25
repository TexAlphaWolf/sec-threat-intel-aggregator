from __future__ import annotations

import gzip
import io
import json
import zipfile
from datetime import UTC, datetime

import pytest

from intelagg import demo, parsers
from intelagg.parsers import FormatError


def by_value(result: parsers.ParseResult) -> dict[str, parsers.Sighting]:
    return {s.value: s for s in result.sightings}


def test_urlhaus() -> None:
    r = parsers.urlhaus_csv("urlhaus", demo.urlhaus(demo.DAY1, False))
    assert (r.rows, r.accepted, len(r.sightings)) == (5, 4, 4)
    assert r.rejected == {"non-public address": 1}
    assert r.examples["non-public address"] == "http://10.0.0.5/x.sh"
    assert r.feed_time == datetime(2026, 12, 1, 5, 55, tzinfo=UTC)
    s = by_value(r)["http://45.95.147.10/bins/mozi.m"]
    assert s.tags == ("elf", "mozi")
    assert s.reported_first_seen == datetime(2026, 11, 30, 22, 10, 5, tzinfo=UTC)
    assert s.reference == "https://urlhaus.abuse.ch/url/3000001/"
    assert s.extra == {"url_status": "online", "threat": "malware_download"}
    assert "http://malware-cdn.test/payload.exe" in by_value(r)  # %2e is an unreserved character
    assert "http://dropper.test/b/loader.ps1" in by_value(r)  # defanged, with a dot segment


def test_csv_header_in_the_first_line_and_columns_moved() -> None:
    data = b'url,id,tags\n"http://evil.example/a","1","x"\n"http://evil.example/b","2",""\n'
    r = parsers.urlhaus_csv("urlhaus", data)
    assert [s.value for s in r.sightings] == ["http://evil.example/a", "http://evil.example/b"]
    assert r.sightings[0].tags == ("x",)


def test_csv_without_header_or_html_is_a_format_error() -> None:
    with pytest.raises(FormatError, match="no header"):
        parsers.urlhaus_csv("urlhaus", b'"1","http://evil.example/a"\n')
    with pytest.raises(FormatError, match="HTML"):
        parsers.urlhaus_csv("urlhaus", b"<!DOCTYPE html><html><body>Unauthorized</body></html>")


def test_threatfox() -> None:
    r = parsers.threatfox_csv("threatfox", demo.threatfox(demo.DAY1))
    assert (r.rows, r.accepted) == (9, 7)
    assert r.rejected == {"unsupported type (sha3_384_hash)": 1, "non-public address": 1}
    found = {(s.type, s.value, s.port) for s in r.sightings}
    assert ("ipv4", "45.95.147.10", 443) in found and ("ipv4", "45.95.147.10", 8080) in found
    assert ("ipv6", "2a0d:5600:24::5", 443) in found
    assert ("url", "http://45.95.147.10/bins/mozi.m", None) in found
    cdn = next(s for s in r.sightings if s.value == "cdn.popular.example")
    assert cdn.malware is None and cdn.confidence == 25  # "Unknown malware" is not a family
    assert cdn.extra["is_compromised"] == "True" and cdn.reference is None  # "None" is an empty field
    c2 = next(s for s in r.sightings if s.port == 443 and s.type == "ipv4")
    assert (c2.malware, c2.confidence, c2.tags, c2.extra) == (
        "Cobalt Strike",
        100,
        ("c2", "cobaltstrike"),
        {"threat_type": "botnet_cc", "is_compromised": "False"},
    )


def test_threatfox_odd_rows() -> None:
    data = b'# "ioc_value","ioc_type","confidence_level"\n"8.8.8.8","ip:port",""\n"x","",""\n'
    r = parsers.threatfox_csv("threatfox", data)
    assert r.sightings[0].port is None and r.sightings[0].confidence is None
    assert r.rejected == {"unsupported type (none)": 1}


def test_bazaar_adds_md5_and_sha1_of_the_same_file() -> None:
    r = parsers.bazaar_csv("bazaar", demo.bazaar(demo.DAY1))
    assert (r.rows, r.accepted, len(r.sightings)) == (4, 3, 9)
    assert r.rejected == {"hash of an empty file": 1}
    sha256, md5, _ = demo._hashes(1)
    assert by_value(r)[md5].extra["sha256_hash"] == sha256
    assert by_value(r)[sha256].malware == "AgentTesla"
    assert by_value(r)[demo._hashes(3)[0]].malware is None  # "n/a"


def test_feodo() -> None:
    r = parsers.feodo_json("feodo", demo.feodo(False))
    assert (r.rows, r.accepted) == (3, 3)
    s = by_value(r)["80.94.95.112"]
    assert (s.port, s.malware, s.extra["status"]) == (443, "Pikabot", "offline")
    r = parsers.feodo_json("feodo", json.dumps([{"ip_address": "10.0.0.1"}, "junk", {"port": 1}]).encode())
    assert r.rejected == {"non-public address": 1, "malformed entry": 2}
    with pytest.raises(FormatError):
        parsers.feodo_json("feodo", b"{not json")
    with pytest.raises(FormatError):
        parsers.feodo_json("feodo", b'{"a": 1}')


def test_kev() -> None:
    r = parsers.kev_json("cisa_kev", demo.kev(demo.DAY1))
    assert (r.rows, r.accepted) == (4, 3)
    assert r.rejected == {"invalid CVE id": 1}
    assert by_value(r)["CVE-2023-4966"].tags == ("ransomware",)
    assert by_value(r)["CVE-2024-3400"].extra["vendorProject"] == "Palo Alto Networks"
    assert r.feed_time == demo.DAY1
    with pytest.raises(FormatError):
        parsers.kev_json("cisa_kev", b'{"vulnerabilities": 3}')
    with pytest.raises(FormatError):
        parsers.kev_json("cisa_kev", b"[")


def test_spamhaus() -> None:
    r = parsers.spamhaus_drop("spamhaus_drop", demo.spamhaus(False))
    assert [s.value for s in r.sightings] == ["5.188.10.0/23", "77.83.36.0/22"]
    assert r.rejected == {"non-public address": 1}
    assert r.sightings[0].extra == {"sblid": "SBL400001", "rir": "ripencc"}
    assert r.feed_time == demo.DAY1
    with pytest.raises(FormatError):
        parsers.spamhaus_drop("spamhaus_drop", b"5.188.10.0/23 ; SBL1\n")
    with pytest.raises(FormatError):
        parsers.spamhaus_drop("spamhaus_drop", b"; only comments\n")
    assert parsers.spamhaus_drop("x", b'[1]\n{"cidr": "8.8.8.0/24"}\n').sightings[0].value == "8.8.8.0/24"


def test_lists() -> None:
    r = parsers.ip_list("x", b"# comment\n8.8.8.8 # trailing\n\n9.9.9.0/24\n10.0.0.1\n;x\n")
    assert [(s.type, s.value) for s in r.sightings] == [("ipv4", "8.8.8.8"), ("cidr", "9.9.9.0/24")]
    assert r.rows == 3
    r = parsers.url_list("x", demo.files(demo.DAY1, False)["openphish"][1])
    assert [s.value for s in r.sightings].count("https://login-secure.example/verify") == 2


def test_compressed_files() -> None:
    assert parsers.ip_list("x", gzip.compress(b"8.8.8.8\n")).sightings[0].value == "8.8.8.8"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("folder/", "")
        z.writestr("list.txt", "8.8.4.4\n")
    assert parsers.ip_list("x", buffer.getvalue()).sightings[0].value == "8.8.4.4"
    empty = io.BytesIO()
    with zipfile.ZipFile(empty, "w"):
        pass
    with pytest.raises(FormatError, match="empty zip"):
        parsers.ip_list("x", empty.getvalue())


def test_epss() -> None:
    t = parsers.epss_csv(demo.epss(demo.DAY1))
    assert (t.model_version, t.score_date, t.rows, t.rejected) == ("v2025.03.14", "2026-12-01", 5, 1)
    assert t.scores["CVE-2024-3400"].epss == pytest.approx(0.94352)
    with pytest.raises(FormatError):
        parsers.epss_csv(b"cve;epss\n")
    with pytest.raises(FormatError):
        parsers.epss_csv(b"#model_version:x\n")
    assert parsers.epss_csv(b"cve,epss,percentile\nbad,1,1\nCVE-2020-0001,x,1\n").rejected == 2


def test_tranco() -> None:
    assert parsers.tranco_csv(demo.tranco(), 3) == ["popular.example", "search.example", "video.example"]
    assert parsers.tranco_csv(b"rank,domain\n1,a.example\n2,localhost\n3,b.example\n", 10) == ["a.example", "b.example"]
    with pytest.raises(FormatError):
        parsers.tranco_csv(b"a.example\n", 10)


def test_when() -> None:
    assert parsers.when("2025-03-01 12:34:56") == datetime(2025, 3, 1, 12, 34, 56, tzinfo=UTC)
    assert parsers.when("2025-03-01") == datetime(2025, 3, 1, tzinfo=UTC)
    assert parsers.when("") is None and parsers.when("soon") is None
