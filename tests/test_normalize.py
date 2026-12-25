from __future__ import annotations

import pytest

from intelagg.normalize import Rejected, cidr, cve, detect, domain, file_hash, ip, normalize, refang, url


def reason(func, value: str) -> str:  # type: ignore[no-untyped-def]
    with pytest.raises(Rejected) as exc:
        func(value)
    return exc.value.reason


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("hxxp://evil[.]example/a", "http://evil.example/a"),
        ("HXXPS://evil(.)example", "https://evil.example"),
        ("evil[dot]example", "evil.example"),
        ("1.2.3[.]4[:]80", "1.2.3.4:80"),
        ("  plain.example  ", "plain.example"),
    ],
)
def test_refang(raw: str, clean: str) -> None:
    assert refang(raw) == clean


def test_addresses() -> None:
    assert ip("8.8.8.8") == ("ipv4", "8.8.8.8")
    assert ip("2001:4860:4860:0:0:0:0:8888") == ("ipv6", "2001:4860:4860::8888")
    assert ip("::ffff:8.8.4.4") == ("ipv4", "8.8.4.4")  # an IPv4-mapped address is the IPv4 address
    assert ip("2002:9df5:9f33::9df5:9f33") == ("ipv4", "157.245.159.51")  # 6to4: the IPv4 gateway it embeds
    assert reason(ip, "2002:0a00:0001::1") == "non-public address"  # 6to4 around a private address
    for value in ("10.1.2.3", "192.168.0.1", "127.0.0.1", "100.64.0.1", "169.254.1.1", "224.0.0.1", "0.0.0.0",
                  "192.0.2.1", "::1", "fe80::1", "240.0.0.1"):  # fmt: skip
        assert reason(ip, value) == "non-public address", value
    assert reason(ip, "999.1.1.1") == "invalid IP address"
    assert reason(ip, "evil.example") == "invalid IP address"


def test_networks() -> None:
    assert cidr("5.188.10.0/23") == ("cidr", "5.188.10.0/23")
    assert cidr("5.188.10.7/23") == ("cidr", "5.188.10.0/23")  # host bits cleared
    assert cidr("8.8.8.8/32") == ("ipv4", "8.8.8.8")
    assert cidr("8.8.8.8") == ("ipv4", "8.8.8.8")
    assert cidr("2a0d:5600:24::/48") == ("cidr", "2a0d:5600:24::/48")
    assert reason(cidr, "10.0.0.0/8") == "non-public address"
    assert reason(cidr, "8.0.0.0/7") == "network too broad"
    assert reason(cidr, "2a00::/12") == "network too broad"
    assert reason(cidr, "8.8.8.0/33") == "invalid network"


def test_domains() -> None:
    assert domain("Evil.Example.") == ("domain", "evil.example")
    assert domain("bücher.example") == ("domain", "xn--bcher-kva.example")
    assert domain("xn--bcher-kva.example") == ("domain", "xn--bcher-kva.example")
    assert domain("_dmarc.evil.example") == ("domain", "_dmarc.evil.example")
    assert reason(domain, "localhost") == "not a domain (single label)"
    assert reason(domain, "1.2.3.4") == "invalid top-level domain"
    assert reason(domain, "-bad.example") == "invalid domain"
    assert reason(domain, "a" * 64 + ".example") == "invalid domain"
    assert reason(domain, "evil.example/path") == "invalid domain"
    assert reason(domain, "") == "empty value"
    assert reason(domain, ".".join(["a" * 60] * 5) + ".example") == "invalid domain"


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("HTTP://Evil.EXAMPLE:80/a/../b/./c", "http://evil.example/b/c"),
        ("https://evil.example:443", "https://evil.example/"),
        ("https://evil.example:8443/x", "https://evil.example:8443/x"),
        ("http://evil.example/%7euser/%2fetc%2Fpasswd", "http://evil.example/~user/%2Fetc%2Fpasswd"),
        ("http://evil.example/a b", "http://evil.example/a%20b"),
        ("http://evil.example/ü", "http://evil.example/%C3%BC"),
        ("http://evil.example/100%", "http://evil.example/100%25"),
        ("http://evil.example/x?q=%2fhome#frag", "http://evil.example/x?q=%2Fhome"),
        ("evil.example/x", "http://evil.example/x"),
        ("hxxp://user:pw@evil[.]example/x", "http://user:pw@evil.example/x"),
        ("http://[2001:4860:4860::8888]:8080/x", "http://[2001:4860:4860::8888]:8080/x"),
        ("http://45.95.147.10/bins/../bins/mozi.m", "http://45.95.147.10/bins/mozi.m"),
        ("http://evil.example/a/b/..", "http://evil.example/a/"),
        ("ftp://files.example/x", "ftp://files.example/x"),
    ],
)
def test_urls(raw: str, clean: str) -> None:
    assert url(raw) == ("url", clean)


def test_bad_urls() -> None:
    assert reason(url, "javascript://alert(1)") == "unsupported URL scheme"
    assert reason(url, "http://10.0.0.1/x") == "non-public address"
    assert reason(url, "http://evil.example:99999/") == "invalid URL"
    assert reason(url, "http:///nohost") == "invalid URL"
    assert reason(url, "http://bad!.example/x") == "invalid domain"
    assert reason(url, "") == "empty value"


def test_hashes_and_cves() -> None:
    assert file_hash("A" * 32) == ("md5", "a" * 32)
    assert file_hash("b" * 40) == ("sha1", "b" * 40)
    assert file_hash("c" * 64, "sha256") == ("sha256", "c" * 64)
    assert reason(file_hash, "z" * 32) == "invalid hash"
    assert reason(file_hash, "a" * 33) == "invalid hash"
    with pytest.raises(Rejected):
        file_hash("a" * 32, "sha256")
    assert (
        reason(file_hash, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == "hash of an empty file"
    )
    assert cve("cve-2024-3400") == ("cve", "CVE-2024-3400")
    assert cve("CVE-2021-1234567") == ("cve", "CVE-2021-1234567")
    assert reason(cve, "CVE-24-1") == "invalid CVE id"


@pytest.mark.parametrize(
    ("raw", "kind"),
    [
        ("CVE-2024-3400", "cve"),
        ("d" * 64, "sha256"),
        ("hxxp://evil[.]example/x", "url"),
        ("8.8.8.8", "ipv4"),
        ("5.188.10.0/23", "cidr"),
        ("evil.example/x", "url"),
        ("evil.example", "domain"),
    ],
)
def test_detect(raw: str, kind: str) -> None:
    assert detect(raw)[0] == kind


def test_detect_rejects() -> None:
    assert reason(detect, "10.0.0.1") == "non-public address"
    assert reason(detect, "   ") == "empty value"
    assert normalize("8.8.8.8", "auto") == ("ipv4", "8.8.8.8")
    assert normalize("a" * 40, "hash") == ("sha1", "a" * 40)
