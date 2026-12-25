# Limitations

- **The weights are a judgement.** They encode how each feed is curated, not a measured precision; nothing here
  measures how many listed indicators are false positives, because no public ground truth exists. What is measured
  is what the feeds publish, how they overlap, and how many entries fall on popular domains or Tor exits, which are
  the usual sources of false positives.
- **One port per listing.** ThreatFox can list one address with several ports; the listing keeps the first port given.
- **No relation between types.** A URL whose host is a listed address, or a domain that resolves to one, is not linked
  to it; nothing is resolved (no DNS queries, no WHOIS).
- **The allowlist is a popularity list.** Tranco's top domains are popular, not necessarily safe; a compromised popular
  site is still left out of the domain blocklists (it stays in STIX, CSV and JSON, tagged).
- **Suricata rules cover addresses and domains.** URLs and hashes are not turned into rules (an HTTP rule per URL, or
  file hashes via `filemd5`, would need the Suricata configuration to match).
- **Feeds change format.** The parsers read column names from headers and fail loudly on a page that is not data, but
  a feed that renames a column needs a parser update; `intelagg rebuild` then replays the stored snapshots.
- **abuse.ch needs a key.** Without `ABUSECH_AUTH_KEY`, URLhaus, ThreatFox and MalwareBazaar are skipped.
- **The time of a listing is when it was downloaded.** A feed checked once a day cannot say at what hour a value
  appeared or left; the decay counts from the last download that still listed it.
