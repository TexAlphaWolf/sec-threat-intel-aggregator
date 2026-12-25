# Contributing

Thank you for taking the time to help.

## Setup

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Before opening a pull request

```bash
ruff check .
ruff format --check .
mypy
pytest --cov
```

All four must pass; CI runs the same on Python 3.11 to 3.14, on Linux, Windows and macOS, checks the exports with
the OASIS STIX validator, Suricata, `named-checkzone` and `ipset` (`tools/validate_exports.sh`), and runs the Docker
image end to end.

## A new feed

Add it to `src/intelagg/sources.py` (URL, format, weight with a reason in `docs/method.md`, the publisher's minimum
interval and terms), a parser in `src/intelagg/parsers.py` if the format is new, a copy in its real format in
`src/intelagg/demo.py`, and tests for the rows it must reject.

## Commit messages

Short imperative subject line in English ("Add the DShield feed"), with a body when the reason is not obvious.
