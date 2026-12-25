# Changelog

## 1.0.0

First release. Twelve public feeds (abuse.ch Feodo Tracker, URLhaus, ThreatFox, MalwareBazaar; Spamhaus DROP IPv4 and
IPv6; Emerging Threats; blocklist.de; CINS Army; OpenPhish; CISA KEV; Tor exits), EPSS enrichment and a Tranco
allowlist. Normalization with reasons for every rejected value, a SQLite store that keeps every listing's history,
scores with reasons, exports to STIX 2.1, Suricata, ipset, RPZ, CSV, JSON lines and plain lists (checked with the
reference tools in CI), a read-only HTTP service with Prometheus metrics and scheduled updates, a Docker image, and a
measurement of the feeds.
