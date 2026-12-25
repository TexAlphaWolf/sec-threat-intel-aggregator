# Feed measurement

Measured at 2026-12-25T09:22:42Z from the stored snapshots. 12 feeds with data; 307,274 rows in their latest files, 307,268 accepted, 305,963 distinct indicators listed now (1,685 of them listed by two feeds or more).

## Per feed

| feed | rows | accepted | unique | listed now, by type | rejected |
|---|---|---|---|---|---|
| feodo | 5 | 5 (100.0%) | 5 | ipv4 5 | - |
| urlhaus | 248,523 | 248,517 (100.0%) | 248,515 | url 248,515 | non-public address 5; invalid top-level domain 1 |
| threatfox | 9,881 | 9,881 (100.0%) | 7,741 | domain 539, ipv4 6,275, md5 119, sha1 118, sha256 274, url 416 | - |
| bazaar | 1,270 | 1,270 (100.0%) | 3,810 | md5 1,270, sha1 1,270, sha256 1,270 | - |
| spamhaus_drop | 1,769 | 1,769 (100.0%) | 1,767 | cidr 1,767 | - |
| spamhaus_drop_v6 | 91 | 91 (100.0%) | 91 | cidr 91 | - |
| et_compromised | 1,884 | 1,884 (100.0%) | 1,884 | ipv4 1,884 | - |
| blocklist_de | 26,684 | 26,684 (100.0%) | 26,684 | ipv4 26,163, ipv6 521 | - |
| cins | 15,000 | 15,000 (100.0%) | 15,000 | ipv4 15,000 | - |
| openphish | 300 | 300 (100.0%) | 300 | url 300 | - |
| cisa_kev | 1,867 | 1,867 (100.0%) | 1,867 | cve 1,867 | - |
| tor_exit | 1,346 | 1,346 (100.0%) | 1,346 | ipv4 1,346 | - |

## Overlap between feeds (what each lists now)

### address

| feed A | feed B | A | B | both | Jaccard |
|---|---|---|---|---|---|
| feodo | threatfox | 5 | 6,275 | 0 | 0.00% |
| feodo | et_compromised | 5 | 1,884 | 0 | 0.00% |
| feodo | blocklist_de | 5 | 26,684 | 0 | 0.00% |
| feodo | cins | 5 | 15,000 | 0 | 0.00% |
| threatfox | et_compromised | 6,275 | 1,884 | 2 | 0.02% |
| threatfox | blocklist_de | 6,275 | 26,684 | 6 | 0.02% |
| threatfox | cins | 6,275 | 15,000 | 3 | 0.01% |
| et_compromised | blocklist_de | 1,884 | 26,684 | 947 | 3.43% |
| et_compromised | cins | 1,884 | 15,000 | 86 | 0.51% |
| blocklist_de | cins | 26,684 | 15,000 | 269 | 0.65% |

### network

| feed A | feed B | A | B | both | Jaccard |
|---|---|---|---|---|---|
| spamhaus_drop | spamhaus_drop_v6 | 1,767 | 91 | 0 | 0.00% |

### url

| feed A | feed B | A | B | both | Jaccard |
|---|---|---|---|---|---|
| urlhaus | threatfox | 248,515 | 416 | 151 | 0.06% |
| urlhaus | openphish | 248,515 | 300 | 0 | 0.00% |
| threatfox | openphish | 416 | 300 | 0 | 0.00% |

### hash

| feed A | feed B | A | B | both | Jaccard |
|---|---|---|---|---|---|
| threatfox | bazaar | 511 | 3,810 | 253 | 6.22% |

## Indicators by number of feeds listing them

| family | 1 feed | 2 feeds | 3 or more |
|---|---|---|---|
| address | 47,270 | 1,265 | 16 |
| cve | 1,867 | 0 | 0 |
| domain | 539 | 0 | 0 |
| hash | 3,815 | 253 | 0 |
| network | 1,858 | 0 | 0 |
| url | 248,929 | 151 | 0 |

## Addresses in DROP netblocks or on Tor exits; entries under a popular domain

| feed | in a DROP netblock | Tor exit | under a top-10,000 domain |
|---|---|---|---|
| feodo | 0 | 0 | - |
| urlhaus | - | - | 212,565 (85.5%) |
| threatfox | 637 | 0 | 57 (6.0%) |
| et_compromised | 39 | 0 | - |
| blocklist_de | 550 | 24 | - |
| cins | 4 | 0 | - |
| openphish | - | - | 197 (65.7%) |

## Change between the first and the last snapshot

| feed | days | added | removed | first snapshot still listed |
|---|---|---|---|---|
| urlhaus | 0.39 | 15,437 | 634 | 233,078 of 233,712 (99.7%) |
| threatfox | 0.39 | 905 | 1,528 | 6,836 of 8,364 (81.7%) |
| bazaar | 0.39 | 579 | 1,347 | 3,231 of 4,578 (70.6%) |
| blocklist_de | 0.39 | 2,890 | 2,817 | 23,794 of 26,611 (89.4%) |
| cins | 0.39 | 4,981 | 4,981 | 10,019 of 15,000 (66.8%) |
| tor_exit | 0.39 | 1 | 2 | 1,345 of 1,347 (99.9%) |

## Scores of the indicators listed now

| score | 0-9 | 10-19 | 20-29 | 30-39 | 40-49 | 50-59 | 60-69 | 70-79 | 80-89 | 90-100 |
|---|---|---|---|---|---|---|---|---|---|---|
| indicators | 0 | 0 | 1 | 48 | 36,088 | 39,514 | 4,852 | 950 | 215,566 | 8,944 |

Blocklist sizes (domains under a popular domain left out):

| min score | cidr | cve | domain | ipv4 | ipv6 | md5 | sha1 | sha256 | url |
|---|---|---|---|---|---|---|---|---|---|
| >= 30 | 1,858 | 1,867 | 512 | 48,030 | 521 | 1,340 | 1,340 | 1,388 | 249,080 |
| >= 50 | 1,858 | 1,867 | 162 | 46,719 | 521 | 1,340 | 1,340 | 1,385 | 214,614 |
| >= 70 | 1,858 | 1,867 | 112 | 3,025 | 0 | 1,340 | 1,340 | 1,373 | 214,542 |
| >= 90 | 1,858 | 1,867 | 0 | 1,231 | 0 | 1,294 | 1,294 | 1,295 | 105 |

## Known exploited vulnerabilities and EPSS

1,867 CVEs in the CISA KEV catalog, 1,867 with an EPSS score (model v2026.06.15, 2026-12-24, 434,025 CVEs scored); 366 known to be used by ransomware.

Median EPSS: 0.5534 for KEV entries, 0.00592 for all scored CVEs. 454 KEV entries (24.3%) have an EPSS below 0.1; KEV entries are 7.9% of the 17,962 CVEs with an EPSS of 0.1 or more.

## Exports (score >= 50)

| format | indicators | lines | bytes | seconds |
|---|---|---|---|---|
| stix | 269,826 | 6,344,197 | 214,716,797 | 4.562 |
| csv | 269,826 | 269,827 | 55,688,541 | 2.394 |
| jsonl | 269,826 | 269,826 | 122,210,063 | 3.65 |
| txt | 47,240 | 47,240 | 681,214 | 0.528 |
| suricata | 49,260 | 529 | 1,513,480 | 0.061 |
| ipset | 49,098 | 49,100 | 1,839,854 | 0.066 |
| rpz | 162 | 328 | 10,017 | 0.019 |

Time: download 372.63 s, parse and store 8.13 s, scoring 10.15 s, whole measurement 28.55 s.
