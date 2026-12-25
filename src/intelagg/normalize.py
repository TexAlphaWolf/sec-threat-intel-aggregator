"""Turn what a feed wrote into one canonical value per indicator, or reject it with a reason.

Two feeds that list the same thing must produce the same string, or the overlap and the deduplication are wrong:
`HXXP://Evil.EXAMPLE:80/a/../b%7e` and `http://evil.example/b~` are one URL. Values that cannot be an indicator on
the internet are rejected instead of exported: a private or reserved address in a firewall blocklist blocks your own
network.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit


class Rejected(ValueError):
    """The value is not a usable indicator; `reason` says why, in a few words."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


_HXXP = re.compile(r"^h[x]{2}p(s?)(://)", re.IGNORECASE)
_DEFANG = (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."), ("[:]", ":"), ("[://]", "://"))
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_HEX = re.compile(r"^[0-9a-f]+$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
# The hashes of an empty file are listed by some feeds; they match every empty file on every machine.
EMPTY_FILE = {
    "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}
_DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21, "ftps": 990}
_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_ALLOWED = _UNRESERVED | set(":/?#[]@!$&'()*+,;=")
# A firewall list with a /4 in it is a mistake, not intelligence.
MIN_PREFIX = {4: 8, 6: 16}


def refang(value: str) -> str:
    """Undo the usual defanging: hxxp://, [.], (dot), [:]."""
    text = value.strip()
    text = _HXXP.sub(lambda m: f"http{m.group(1).lower()}{m.group(2)}", text)
    for old, new in _DEFANG:
        text = text.replace(old, new)
    return text


def _address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        raise Rejected("invalid IP address") from None
    if isinstance(address, ipaddress.IPv6Address):
        # an IPv4-mapped address is the IPv4 address; a 6to4 address (2002::/16) is a host behind the IPv4
        # gateway it embeds, and only that gateway is routable
        address = address.ipv4_mapped or address.sixtofour or address
    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or address.is_loopback
        or address.is_link_local
    ):
        raise Rejected("non-public address")
    return address


def ip(value: str) -> tuple[str, str]:
    address = _address(refang(value))
    return ("ipv4" if address.version == 4 else "ipv6"), str(address)


def cidr(value: str) -> tuple[str, str]:
    text = refang(value)
    if "/" not in text:
        return ip(text)
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise Rejected("invalid network") from None
    if network.num_addresses == 1:
        return ip(str(network.network_address))
    if not network.is_global or network.is_multicast or network.is_reserved:
        raise Rejected("non-public address")
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise Rejected("network too broad")
    return "cidr", str(network)


def domain(value: str) -> tuple[str, str]:
    name = refang(value).rstrip(".").lower()
    if not name:
        raise Rejected("empty value")
    if any(ch in name for ch in " /:@?#\\\t"):
        raise Rejected("invalid domain")
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError:
        raise Rejected("invalid domain") from None
    labels = name.split(".")
    if len(labels) < 2:
        raise Rejected("not a domain (single label)")
    if len(name) > 253 or not all(_LABEL.match(label) for label in labels):
        raise Rejected("invalid domain")
    top = labels[-1]
    if not (top.isalpha() or top.startswith("xn--")):
        raise Rejected("invalid top-level domain")
    return "domain", name


def _percent(text: str) -> str:
    """One spelling for every percent-encoding: unreserved characters decoded, other escapes in upper case,
    characters that may not appear in a URL encoded as UTF-8."""
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "%":
            pair = text[i + 1 : i + 3]
            if len(pair) == 2 and all(c in "0123456789abcdefABCDEF" for c in pair):
                decoded = chr(int(pair, 16))
                out.append(decoded if decoded in _UNRESERVED else "%" + pair.upper())
                i += 3
                continue
            out.append("%25")
        elif ch in _ALLOWED:
            out.append(ch)
        else:
            out.extend(f"%{b:02X}" for b in ch.encode("utf-8"))
        i += 1
    return "".join(out)


def _remove_dot_segments(path: str) -> str:
    """RFC 3986 section 5.2.4: /a/b/../c/./d -> /a/c/d."""
    output: list[str] = []
    for segment in path.split("/")[1:]:
        if segment == "..":
            if output:
                output.pop()
        elif segment != ".":
            output.append(segment)
    trailing = path.endswith(("/.", "/.."))
    return "/" + "/".join(output) + ("/" if trailing and output else "")


def url(value: str) -> tuple[str, str]:
    text = refang(value)
    if not text:
        raise Rejected("empty value")
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise Rejected("invalid URL") from None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise Rejected("unsupported URL scheme")
    host = parts.hostname
    if not host:
        raise Rejected("invalid URL")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        host = domain(host)[1]
    else:
        kind, host = ip(host)
        if kind == "ipv6":
            host = f"[{host}]"
    netloc = parts.netloc.rpartition("@")[0]
    netloc = (netloc + "@" if netloc else "") + host
    if port is not None and port != _DEFAULT_PORTS[scheme]:
        netloc += f":{port}"
    path = _remove_dot_segments(_percent(parts.path)) if parts.path else "/"
    return "url", urlunsplit((scheme, netloc, path, _percent(parts.query), ""))


def file_hash(value: str, kind: str | None = None) -> tuple[str, str]:
    digest = value.strip().lower()
    found = _HASH_TYPES.get(len(digest)) if _HEX.match(digest) else None
    if found is None or (kind is not None and kind != found):
        raise Rejected("invalid hash")
    if digest in EMPTY_FILE:
        raise Rejected("hash of an empty file")
    return found, digest


def cve(value: str) -> tuple[str, str]:
    name = value.strip().upper()
    if not _CVE.match(name):
        raise Rejected("invalid CVE id")
    return "cve", name


def detect(value: str) -> tuple[str, str]:
    """Normalize a value whose type is not known: a lookup, or a list that mixes types."""
    text = refang(value)
    if not text:
        raise Rejected("empty value")
    if text.upper().startswith("CVE-"):
        return cve(text)
    if _HEX.match(text.lower()) and len(text) in _HASH_TYPES:
        return file_hash(text)
    if "://" in text:
        return url(text)
    try:
        return cidr(text)
    except Rejected as exc:
        if exc.reason != "invalid IP address" and exc.reason != "invalid network":
            raise
    if "/" in text:
        return url(text)
    return domain(text)


_BY_KIND = {
    "ip": ip,
    "cidr": cidr,
    "domain": domain,
    "url": url,
    "cve": cve,
    "auto": detect,
}


def normalize(value: str, kind: str) -> tuple[str, str]:
    """`kind`: ip, cidr (an address or a network), domain, url, md5, sha1, sha256, hash, cve or auto."""
    if kind in ("md5", "sha1", "sha256"):
        return file_hash(value, kind)
    if kind == "hash":
        return file_hash(value)
    return _BY_KIND[kind](value)
