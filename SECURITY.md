# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's
[private vulnerability reporting](https://github.com/TexAlphaWolf/sec-threat-intel-aggregator/security/advisories/new)
for this repository instead. Describe the problem, how to reproduce it and the version you used; you will get an
answer within a week.

## How the tool treats what it downloads and what it is given

- Feed contents are untrusted input. They are parsed as data only (CSV, JSON, plain lines), never evaluated; every
  value is normalised and validated before it is stored, and private or reserved addresses never reach an export.
- Downloads are limited in size (512 MB), have a timeout, and respect each publisher's minimum interval.
- The abuse.ch Auth-Key is read from the environment and sent only in the download URL, as abuse.ch requires. It is
  not written to the data folder, the database or the logs, and error messages are built from the HTTP status and the
  error's reason, never from the URL.
- The HTTP service answers GET only, opens the database read-only, limits the length of requests and values, and
  answers in JSON or plain text. It listens on 127.0.0.1 unless told otherwise.
- The Docker image runs as an unprivileged user (uid 10001) and works with a read-only root filesystem and no
  capabilities.

The demo feeds (`intelagg demo`) use reserved names (`.example`, `.test`) and made-up values.
