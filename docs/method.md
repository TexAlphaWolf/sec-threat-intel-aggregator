# Method

## From a feed's row to an indicator

Each feed has its own parser (`src/intelagg/parsers.py`). The abuse.ch CSV parsers read the column names from the
header, so a column added or moved by the feed does not shift values into the wrong field. A file that is not the
expected format at all (an HTML login page, an error message) is reported as a failed ingest instead of being stored as
an empty feed.

Every value then goes through `src/intelagg/normalize.py`:

| type | canonical form | rejected |
|---|---|---|
| IPv4 / IPv6 | `ipaddress` form; an IPv4-mapped IPv6 address, and a 6to4 address (2002::/16), become the IPv4 address they carry | private, loopback, link-local, multicast, reserved, documentation, shared (CGNAT) and unspecified addresses |
| network | network address with host bits cleared; a /32 or /128 becomes an address | non-public, or wider than /8 (IPv4) or /16 (IPv6) |
| domain | lower case, no trailing dot, IDNA (punycode) | single labels, numeric top-level domains, labels over 63 characters, names over 253 |
| URL | lower-case scheme and host, host normalised as a domain or address, default port dropped, `.` and `..` segments resolved (RFC 3986 5.2.4), percent-escapes of unreserved characters decoded and the others in upper case, characters that may not appear encoded as UTF-8, fragment dropped | schemes other than http, https, ftp, ftps; hosts that are not public |
| MD5 / SHA-1 / SHA-256 | lower-case hex, type from the length | wrong length or alphabet; the hashes of an empty file |
| CVE | `CVE-YYYY-NNNN...` in upper case | anything else |

Defanged values are refanged first (`hxxp://`, `[.]`, `(.)`, `[dot]`, `[:]`).

A ThreatFox `ip:port` keeps the port as an attribute of the address. A MalwareBazaar row is one file: its SHA-256
counts as the row, and its MD5 and SHA-1 are added as the same file's other names. A value listed twice in one file
(ThreatFox with two ports) is one listing.

## Storage and time

Each download is kept as published under `data/raw/<feed>/<UTC time>.<ext>`. Ingesting a snapshot makes it the
feed's latest: its values are *listed*, the feed's other values are not, and each listing remembers when the feed was
first and last seen listing it. A feed that publishes the same file again confirms every listing (its last-seen time
moves) without being parsed again. Indicators are never deleted: one that leaves a feed decays (below) and keeps its
history if it comes back.

## Score

For each listing of an indicator, *p* is:

- the feed's **weight** (below);
- times ThreatFox's own **confidence** (0-100) where it gives one;
- times 0.5 when the feed itself marks the entry **offline** (URLhaus `url_status`, Feodo Tracker `status`);
- times 0.5 when ThreatFox marks it a **compromised legitimate resource** (`is_compromised`): blocking it blocks its
  owner too; it is also tagged `compromised`;
- times 0.5 ^ (days since the feed last listed it / **half-life**), when the feed no longer lists it. Half-lives:
  7 days for an address, 14 for a URL, 30 for a domain or a network, 365 for a hash.

Two more pieces of evidence: an address inside a network Spamhaus DROP lists now counts with DROP's weight, and a
CVE's EPSS probability counts as its own *p*. The score is `round(100 x (1 - (1 - p1)(1 - p2)...))`: independent
chances of being right, combined. Two feeds at 0.5 give 75; no number of weak feeds reaches 100.

Context feeds do not score: an address on the Tor exit list is tagged `tor-exit`. A domain (or a URL's host) under one
of the Tranco top 10,000 domains is tagged `popular-domain`, and domains with that tag are left out of the blocklist
exports.

### The weights

| feed | weight | why |
|---|---|---|
| Spamhaus DROP | 0.95 | networks reviewed by Spamhaus and handed to criminals outright; designed to be dropped by routers |
| Feodo Tracker | 0.90 | C2 servers of a few botnet families, verified by abuse.ch |
| MalwareBazaar | 0.90 | a hash is a sample someone uploaded and classified; it cannot be reassigned |
| CISA KEV | 0.90 | exploitation observed by CISA; the catalog only adds an entry with evidence |
| URLhaus | 0.85 | URLs reviewed by the URLhaus community, with an online/offline status |
| ThreatFox | 0.80 | community submissions with a confidence each; the confidence multiplies |
| OpenPhish | 0.75 | automatically detected phishing pages; short-lived |
| Emerging Threats | 0.60 | compromised hosts: real but often shared or reassigned addresses |
| blocklist.de, CINS Army | 0.50 | hosts that attacked sensors: scanners and brute-forcers, often residential or shared |

They are a policy, not a measurement, and can be changed in `src/intelagg/sources.py`. The measurement does not use
them.

## Measurement

`intelagg measure` computes, from the database and the fetch log:

- per feed: rows in the latest file, rows accepted and rejected by reason (with the first example of each), distinct
  indicators, values listed twice in one file, the age of what is listed (from the feed's own first-seen dates);
- overlap: for each family (addresses, networks, domains, URLs, hashes), every pair of feeds: how many values both
  list now, and the Jaccard index (both / either);
- how many indicators one, two, or three or more feeds list;
- how many addresses each feed lists that are inside a DROP network or are Tor exits, and how many domains and URL
  hosts are under a Tranco top-10,000 domain;
- change between the first and the last snapshot of each feed: added, removed, and how many of the first snapshot's
  values are still listed;
- the score histogram and the size of the blocklists at 30, 50, 70 and 90;
- CISA KEV against EPSS: how many KEV entries have an EPSS score, the medians, how many KEV entries have an EPSS below
  0.1, and what share of all CVEs with an EPSS of 0.1 or more are in KEV;
- each export's size and generation time, and the time to download, store and score.

The blocklist sizes and the export figures in the measurement count the indicators **listed now**. The exports
written by `intelagg export` and served by `intelagg serve` also keep, while their decayed score stays above the
threshold, indicators that left their feed recently, so they are slightly larger.

`tools/run_real.ps1` runs the update and the measurement in Docker, writes every export and has it read by the tool
that consumes it: the OASIS STIX validator, Suricata and BIND's `named-checkzone`.
