# sec-threat-intel-aggregator

[![CI](https://github.com/TexAlphaWolf/sec-threat-intel-aggregator/actions/workflows/ci.yml/badge.svg)](https://github.com/TexAlphaWolf/sec-threat-intel-aggregator/actions/workflows/ci.yml)
[![CodeQL](https://github.com/TexAlphaWolf/sec-threat-intel-aggregator/actions/workflows/codeql.yml/badge.svg)](https://github.com/TexAlphaWolf/sec-threat-intel-aggregator/actions/workflows/codeql.yml)

`intelagg` collects twelve public threat intelligence feeds, turns every entry into one canonical indicator,
deduplicates them across feeds, scores each one from 0 to 100 **with the reasons**, and exports the result in the
formats the tools that use it read: STIX 2.1, Suricata rules, `ipset`, a DNS Response Policy Zone, CSV, JSON lines and
plain blocklists. A small read-only HTTP service serves the same blocklists to firewalls and resolvers, answers
lookups and exposes Prometheus metrics, and can update the feeds on a schedule.

It also **measures the feeds themselves**: what each one publishes, how much of it is rejected and why, how much the
feeds overlap, how many entries are popular domains or Tor exits, how fast they change, and whether the CISA catalog
of exploited vulnerabilities agrees with EPSS. The numbers below come from real downloads; `tests/test_docs.py`
checks every one of them against [docs/results/measure.json](docs/results/measure.json).

## Results

Two downloads of every feed, on 2026-12-24 at 23:59 UTC and 9 hours later, measured at 2026-12-25T09:22:42Z
([measure.md](docs/results/measure.md), [measure.json](docs/results/measure.json)):

- **307,274 rows** in the feeds' latest files, **6 rejected** (5 URLs on private addresses, 1 URL whose host is a
  truncated address), **305,963 distinct indicators** listed now.
- **The feeds barely overlap.** Only **1,685** indicators are listed by two feeds or more. The largest overlap
  between address feeds is Emerging Threats and blocklist.de: **947** addresses in common, a Jaccard index of
  **3.43%**. ThreatFox and MalwareBazaar share **253** hashes; ThreatFox and URLhaus **151** URLs. Aggregating adds
  coverage, it does not confirm much.
- **85.5% of URLhaus is on popular domains**: **212,565** of its URLs are under a Tranco top-10,000 domain, and
  **207,587** of them under `githubusercontent.com` alone. So are **65.7%** of OpenPhish's phishing URLs (free page
  hosts: `pages.dev`, `vercel.app`, `workers.dev`). Blocking those domains would break the web; these entries can only
  be blocked by full URL, which is why domains under a popular domain stay out of the domain blocklists.
- **637** of ThreatFox's **6,275** C2 addresses sit inside a Spamhaus DROP netblock, and blocklist.de lists **24** Tor
  exit relays.
- **In 9 hours** CINS Army replaced **4,981** of its **15,000** addresses (**66.8%** still listed), MalwareBazaar kept
  **70.6%** of its hashes and ThreatFox **81.7%**, while URLhaus kept **99.7%** and added **15,437** URLs.
- **CISA KEV against EPSS**: the median EPSS of the **1,867** KEV entries is **0.5534**, against **0.00592** for all
  **434,025** scored CVEs, but **454** KEV entries (**24.3%**) have an EPSS below 0.1, and KEV holds only **7.9%** of
  the **17,962** CVEs with an EPSS of 0.1 or more: the two lists answer different questions (observed exploitation,
  predicted exploitation), and neither replaces the other.
- **Blocklists at score 50 or more**: **46,719** IPv4 and **521** IPv6 addresses, **1,858** networks, **162**
  domains, **214,614** URLs.
- **Every export passed the tool that reads it**, on the real data: `stix2-validator --strict` (STIX JSON: Valid),
  Suricata 8.0.9 with `--init-errors-fatal` (**650** rules loaded, exit code 0) and BIND 9.20's `named-checkzone`
  (OK) ([validation.txt](docs/results/validation.txt)).
- **Time**: downloading took **372.63 s** (URLhaus, 64.6 MB, **355.9 s** of it), parsing and storing **8.13 s**,
  scoring every indicator **10.15 s**.

![measurement](docs/measure.png)

## The feeds

| feed | what it lists | weight |
|---|---|---|
| abuse.ch Feodo Tracker | botnet C2 servers (IP) | 0.90 |
| abuse.ch URLhaus | malware distribution URLs, last 30 days | 0.85 |
| abuse.ch ThreatFox | IOCs shared by the community, last 48 hours (IP:port, domain, URL, hashes) | 0.80 x ThreatFox's own confidence |
| abuse.ch MalwareBazaar | malware sample hashes, last 48 hours | 0.90 |
| Spamhaus DROP (IPv4, IPv6) | netblocks run by criminals | 0.95 |
| Proofpoint Emerging Threats | compromised hosts | 0.60 |
| blocklist.de | hosts that attacked its sensors, last 48 hours | 0.50 |
| CINS Army | hosts with a poor reputation | 0.50 |
| OpenPhish | phishing URLs | 0.75 |
| CISA KEV | known exploited vulnerabilities | 0.90 |
| Tor Project | current exit relays (context: tagged, not scored) | - |
| FIRST EPSS | probability that a CVE is exploited in the next 30 days (enrichment) | - |
| Tranco | the most popular domains (allowlist: kept out of domain blocklists) | - |

The weights are a policy set by hand from how each feed is curated ([docs/method.md](docs/method.md)), not a
measurement; the measured numbers do not depend on them.

## How a score is made

Each listing is evidence with a probability: the feed's weight, times ThreatFox's confidence where it gives one,
halved for an entry the feed itself marks offline, and halved again for every half-life (7 days for an address, 14
for a URL, 30 for a domain or network, a year for a hash) since the feed stopped listing it. Independent evidence
combines like independent chances (noisy-OR): `1 - (1 - p1)(1 - p2)...`. An address inside a Spamhaus DROP netblock
counts as evidence from DROP; a CVE's EPSS probability counts as evidence too.

```
$ intelagg --data demo lookup 'hxxp://45.95.147[.]10/bins/mozi.m'      # on the demo feeds
url http://45.95.147.10/bins/mozi.m: score 91
  threatfox 0.80 x confidence 50% (listed now)
  urlhaus 0.85 (listed now)
  tags: elf, mozi
  malware: Mozi
  first listed 2026-12-01T06:00:00Z, last listed 2026-12-02T06:00:00Z
```

Two feeds writing the same thing differently must produce the same indicator, or the overlap and the deduplication
are wrong: values are refanged (`hxxp`, `[.]`), lower-cased where case does not matter, internationalised names are
converted to punycode, URLs get one spelling (default port dropped, `../` resolved, percent-escapes normalised,
fragment dropped). Values that cannot be an indicator on the internet are rejected with a reason: private, reserved
and documentation addresses (a private address in a firewall blocklist blocks your own network), networks wider than
/8, the hashes of an empty file, malformed values.

## Quick start (Docker)

```powershell
docker build -t intelagg .
docker volume create intelagg-data
# the service on http://localhost:8080, updating the feeds every hour
docker run -d --name intelagg -p 8080:8080 -e ABUSECH_AUTH_KEY -v intelagg-data:/data --read-only --tmpfs /tmp --cap-drop ALL intelagg
curl http://localhost:8080/blocklist/ipv4.txt
curl "http://localhost:8080/v1/lookup?value=evil.example"
```

Without a network, on made-up copies of every feed:

```bash
docker run --rm -v intelagg-data:/data intelagg demo /data/demo
docker run --rm -v intelagg-data:/data intelagg --data /data/demo rebuild
docker run --rm -v intelagg-data:/data intelagg --data /data/demo export -f suricata --min-score 50
```

### abuse.ch key

URLhaus, ThreatFox and MalwareBazaar need a free Auth-Key since June 2025 (create one at
<https://auth.abuse.ch/>). Put it in the `ABUSECH_AUTH_KEY` environment variable; `docker run -e ABUSECH_AUTH_KEY`
passes it by name, so it is not on the command line. It travels only in the download URL, as abuse.ch requires: it is
never written to the data folder, the database, the logs or an error message. Without a key those three feeds are
skipped and the rest work.

## Command line

```
intelagg update                       download the feeds that are due (each publisher's interval is respected) and store them
intelagg export -f stix|csv|jsonl|txt|suricata|ipset|rpz [--type ipv4] [--min-score 50] [-o FILE]
intelagg lookup VALUE                 what the feeds say about one value, and why it scores what it scores
intelagg serve [--update-every 3600]  the HTTP service
intelagg measure --out results        measure the stored feeds: measure.json, measure.md, measure.png
intelagg rebuild                      store every downloaded snapshot again (after a parser change)
intelagg sources | fetch | ingest | render | demo
```

Every download is kept as published under `data/raw/<feed>/<UTC time>`, so a parser fix can be replayed on old data
and the measurement reproduced. Exit codes: 0 done, 1 done but a feed failed, 2 bad usage.

## HTTP service

| route | answer |
|---|---|
| `GET /blocklist/<type>.txt?min_score=50` | one indicator per line (`ipv4`, `ipv6`, `cidr`, `domain`, `url`, hashes, `cve`) |
| `GET /v1/export/<format>?min_score=50&type=...` | `stix`, `csv`, `jsonl`, `suricata`, `ipset`, `rpz` |
| `GET /v1/lookup?value=...` | score, reasons, every listing with its dates |
| `GET /metrics` | Prometheus: indicators by type, rows and age of each feed, update failures |
| `GET /health` | for the container health check |

Read-only: only GET is answered and the database is opened read-only; inputs are length-limited; answers are JSON
or plain text.

## Exports, checked by the tools that read them

| format | for | checked in CI with |
|---|---|---|
| STIX 2.1 bundle | threat intelligence platforms (MISP, OpenCTI) | OASIS `stix2-validator --strict` |
| Suricata rules | IDS: addresses, and domains in DNS queries and TLS SNI | `suricata -T --init-errors-fatal` |
| ipset | Linux firewalls | `ipset restore` into the kernel, members counted |
| RPZ zone | DNS resolvers (BIND, Unbound, PowerDNS) | `named-checkzone` |
| txt, CSV, JSON lines | anything else | |

Domains under a popular (Tranco top 10,000) domain are left out of the blocklist formats, because blocking
`cdn.popular.example` for one bad file breaks a site everyone uses; the STIX, CSV and JSON exports keep them, tagged
`popular-domain`, for an analyst to decide.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest --cov
```

CI runs the tests on Python 3.11 to 3.14 (Linux, Windows, macOS), checks the exports with the reference tools,
runs the Docker image end to end from bash and PowerShell, and CodeQL. More: [method](docs/method.md),
[architecture](docs/architecture.md), [limitations](docs/limitations.md).

## Credits and terms

Data from abuse.ch (CC0), The Spamhaus Project (free DROP data, credited; at most one download per hour), Proofpoint
Emerging Threats, blocklist.de, CINS Army, OpenPhish (community feed), CISA, the Tor Project, FIRST (EPSS) and
Tranco (Le Pochat et al., NDSS 2019). Each feed's terms apply to its data; `intelagg sources` lists them. The data is
not part of this repository.

MIT License.
