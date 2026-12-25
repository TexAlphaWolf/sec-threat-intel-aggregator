# Architecture

```
sources.py   the feeds: URL, format, weight, publisher's minimum interval, terms
fetch.py     polite downloads (interval, conditional GET), every snapshot kept as published, the key never stored
parsers.py   one parser per format -> Sighting records + rejected rows by reason
normalize.py one canonical value per indicator, or a reason to reject it
store.py     SQLite: indicator, sighting (listing per feed), snapshot, epss, allowlist, meta
pipeline.py  fetch -> parse -> store, per feed; a failing feed does not stop the others
score.py     0-100 with reasons: weights, confidence, offline, decay, DROP containment, EPSS, allowlist
export.py    STIX 2.1, CSV, JSON lines, txt, Suricata, ipset, RPZ
serve.py     read-only HTTP service, Prometheus metrics, optional scheduled updates
measure.py   the feed measurement; report.py renders it (Markdown, PNG)
cli.py       the command line; demo.py a made-up copy of every feed in its real format
```

## Data

```
data/
  raw/<feed>/<UTC time>.<ext>   every download, as published
  raw/<feed>/meta.json          last check, ETag, Last-Modified
  fetch-log.jsonl               one line per download attempt: status, bytes, seconds
  intel.db                      SQLite (WAL)
```

Tables:

- `indicator (id, type, value)`, unique on type and value;
- `sighting (indicator, source, listed, observed_first, observed_last, reported_first, reported_last, confidence,
  port, malware, tags, reference, extra)`: one row per indicator and feed;
- `snapshot (source, observed_at, file, sha256, feed_time, rows, accepted, sightings, unique_values, rejected,
  examples, added, removed, seconds)`: one row per ingested or confirmed snapshot;
- `epss (cve, epss, percentile)`, `allowlist (value, rank)`, `meta (key, value)`.

Ingesting a snapshot is one transaction: the values go into a temporary table, new indicators are inserted, the
feed's listings are all marked unlisted, and an upsert marks the snapshot's values listed again with their new
last-seen time. Added and removed values are counted against the previous listed set in the same transaction.

## Service

`intelagg serve` opens the database read-only per request; scores are computed once per database change (or per hour,
because they decay) and cached. With `--update-every`, a background thread with its own writable connection updates
the feeds; SQLite's WAL lets the readers continue meanwhile. The Docker image runs it as an unprivileged user with a
health check, and works with a read-only root filesystem and no capabilities.
