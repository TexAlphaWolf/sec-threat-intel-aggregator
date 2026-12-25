"""Markdown and a figure from measure.json. Pure functions of the JSON, so the docs can be rebuilt and checked."""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any


def n(value: int | float) -> str:
    return f"{value:,}"


def _table(head: list[str], rows: list[list[str]]) -> list[str]:
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return out


def render_measure(m: dict[str, Any]) -> str:
    t = m["totals"]
    lines = [
        "# Feed measurement",
        "",
        f"Measured at {m['now']} from the stored snapshots. {t['sources_with_data']} feeds with data; "
        f"{n(t['rows'])} rows in their latest files, {n(t['accepted'])} accepted, "
        f"{n(t['listed_now'])} distinct indicators listed now "
        f"({n(t['in_two_or_more'])} of them listed by two feeds or more).",
        "",
        "## Per feed",
        "",
    ]
    rows = []
    for s in m["sources"]:
        if s["kind"] not in ("indicators", "context"):
            continue
        types = ", ".join(f"{k} {n(v)}" for k, v in s["by_type"].items())
        rejected = "; ".join(f"{k} {n(v)}" for k, v in s["rejected"].items()) or "-"
        rows.append(
            [s["name"], n(s["rows"]), f"{n(s['accepted'])} ({s['accepted_pct']}%)", n(s["unique"]), types, rejected]
        )
    lines += _table(["feed", "rows", "accepted", "unique", "listed now, by type", "rejected"], rows)
    lines += ["", "## Overlap between feeds (what each lists now)", ""]
    for family, pairs in m["overlap"].items():
        rows = [
            [p["a"], p["b"], n(p["a_size"]), n(p["b_size"]), n(p["both"]), f"{100 * p['jaccard']:.2f}%"]
            for p in pairs
            if p["both"] or len(pairs) <= 10
        ]
        if not rows:
            lines += [f"{family}: no value listed by two feeds.", ""]
            continue
        lines += [f"### {family}", ""]
        lines += _table(["feed A", "feed B", "A", "B", "both", "Jaccard"], rows)
        lines.append("")
    lines += ["## Indicators by number of feeds listing them", ""]
    rows = [
        [family, n(c.get("1", 0)), n(c.get("2", 0)), n(c.get("3", 0))]
        for family, c in m["sources_per_indicator"].items()
    ]
    lines += _table(["family", "1 feed", "2 feeds", "3 or more"], rows)
    context = [s for s in m["sources"] if "addresses_in_drop" in s or "popular_domain_hits" in s]
    if context:
        lines += ["", "## Addresses in DROP netblocks or on Tor exits; entries under a popular domain", ""]
        rows = [
            [
                s["name"],
                n(s["addresses_in_drop"]) if "addresses_in_drop" in s else "-",
                n(s["addresses_tor_exit"]) if "addresses_tor_exit" in s else "-",
                f"{n(s['popular_domain_hits'])} ({s['popular_domain_pct']}%)" if "popular_domain_hits" in s else "-",
            ]
            for s in context
        ]
        lines += _table(
            ["feed", "in a DROP netblock", "Tor exit", f"under a top-{n(m['allowlist_size'])} domain"], rows
        )
    churn = [s for s in m["sources"] if "churn" in s]
    if churn:
        lines += ["", "## Change between the first and the last snapshot", ""]
        rows = [
            [s["name"], str(s["churn"]["days"]), n(s["churn"]["added"]), n(s["churn"]["removed"]),
             f"{n(s['churn']['still_listed_from_first'])} of {n(s['churn']['first_unique'])} ({s['churn']['still_listed_pct']}%)"]
            for s in churn
        ]  # fmt: skip
        lines += _table(["feed", "days", "added", "removed", "first snapshot still listed"], rows)
    lines += ["", "## Scores of the indicators listed now", ""]
    lines += _table(
        ["score", *m["scores"]["histogram"].keys()],
        [["indicators", *(n(v) for v in m["scores"]["histogram"].values())]],
    )
    lines += ["", "Blocklist sizes (domains under a popular domain left out):", ""]
    kinds = sorted({k for b in m["blocklists"].values() for k in b})
    rows = [[f">= {t}", *(n(b.get(k, 0)) for k in kinds)] for t, b in m["blocklists"].items()]
    lines += _table(["min score", *kinds], rows)
    c = m["cve"]
    if c:
        lines += [
            "",
            "## Known exploited vulnerabilities and EPSS",
            "",
            f"{n(c['kev'])} CVEs in the CISA KEV catalog, {n(c['kev_with_epss'])} with an EPSS score "
            f"(model {c['epss_model']}, {c['epss_date']}, {n(c['epss_cves'])} CVEs scored); "
            f"{n(c['kev_ransomware'])} known to be used by ransomware.",
        ]
        if "kev_epss_median" in c:
            lines += [
                "",
                f"Median EPSS: {c['kev_epss_median']} for KEV entries, {c['all_epss_median']} for all scored CVEs. "
                f"{n(c['kev_epss_below_0_1'])} KEV entries ({c['kev_epss_below_0_1_pct']}%) have an EPSS below 0.1; "
                f"KEV entries are {c['kev_share_of_epss_at_least_0_1_pct']}% of the "
                f"{n(c['all_epss_at_least_0_1'])} CVEs with an EPSS of 0.1 or more.",
            ]
    lines += ["", "## Exports (score >= 50)", ""]
    rows = [
        [fmt, n(e["indicators"]), n(e["lines"]), n(e["bytes"]), str(e["seconds"])] for fmt, e in m["exports"].items()
    ]
    lines += _table(["format", "indicators", "lines", "bytes", "seconds"], rows)
    s = m["seconds"]
    lines += [
        "",
        f"Time: download {s['download']} s, parse and store {s['ingest']} s, scoring {s['scoring']} s, "
        f"whole measurement {s['measure']} s.",
        "",
    ]
    return "\n".join(lines)


def figure(m: dict[str, Any], path: Path) -> None:
    # imported by name, so the type checker does not have to read matplotlib's and NumPy's stubs
    matplotlib: Any = importlib.import_module("matplotlib")
    matplotlib.use("Agg")
    plt: Any = importlib.import_module("matplotlib.pyplot")

    fig, axes = plt.subplots(2, 2, figsize=(13, 9.5))
    feeds = [s for s in m["sources"] if s["kind"] in ("indicators", "context")]
    ax = axes[0][0]
    names = [s["name"] for s in feeds]
    accepted = [s["accepted"] for s in feeds]
    rejected = [s["rows"] - s["accepted"] for s in feeds]
    ax.barh(names, accepted, color="#3b7dd8", label="accepted")
    ax.barh(names, rejected, left=accepted, color="#d8513b", label="rejected")
    ax.set_xscale("symlog")
    ax.invert_yaxis()
    ax.set_title("Rows in each feed's latest file")
    ax.legend(loc="lower right")

    ax = axes[0][1]
    pairs = m["overlap"].get("address", [])
    members = sorted({p["a"] for p in pairs} | {p["b"] for p in pairs}, key=names.index) if pairs else []
    if members:
        grid = [[float("nan") if a == b else 0.0 for b in members] for a in members]
        for p in pairs:
            i, j = members.index(p["a"]), members.index(p["b"])
            grid[i][j] = grid[j][i] = p["jaccard"]
        image = ax.imshow(grid, cmap="Blues", vmin=0, vmax=max(0.05, max(p["jaccard"] for p in pairs)))
        ax.set_xticks(range(len(members)), members, rotation=45, ha="right")
        ax.set_yticks(range(len(members)), members)
        for p in pairs:
            i, j = members.index(p["a"]), members.index(p["b"])
            for x, y in ((i, j), (j, i)):
                ax.text(y, x, f"{n(p['both'])}", ha="center", va="center", fontsize=8)
        fig.colorbar(image, ax=ax, label="Jaccard")
    ax.set_title("IP address feeds: addresses listed by both (colour: Jaccard)")

    ax = axes[1][0]
    churn = [s for s in m["sources"] if "churn" in s]
    if churn:
        names = [s["name"] for s in churn]
        kept = [s["churn"]["still_listed_pct"] for s in churn]
        bars = ax.barh(names, kept, color="#3b7dd8")
        for bar, s in zip(bars, churn, strict=True):
            c = s["churn"]
            ax.text(
                bar.get_width() + 1,
                bar.get_y() + bar.get_height() / 2,
                f"{c['still_listed_pct']}%  (+{n(c['added'])} / -{n(c['removed'])})",
                va="center",
                fontsize=8,
            )
        ax.set_xlim(0, 135)
        ax.invert_yaxis()
        ax.set_xlabel("% of the first snapshot still listed")
        hours = max(s["churn"]["days"] for s in churn) * 24
        ax.set_title(f"What each feed still lists after {hours:.0f} hours (added / removed)")
    else:
        ax.set_title("Change between snapshots (needs two downloads)")
        ax.axis("off")

    ax = axes[1][1]
    c = m["cve"]
    if c.get("kev_epss_deciles") and c.get("all_epss_deciles"):
        ticks = [10 * (i + 1) for i in range(9)]
        ax.plot(ticks, c["all_epss_deciles"], marker="o", label=f"all scored CVEs ({n(c['epss_cves'])})")
        ax.plot(ticks, c["kev_epss_deciles"], marker="o", label=f"CISA KEV ({n(c['kev_with_epss'])})")
        ax.set_yscale("log")
        ax.set_xlabel("percentile of CVEs")
        ax.set_ylabel("EPSS")
        ax.legend()
    ax.set_title("EPSS: known exploited vs all CVEs")
    fig.suptitle(f"intelagg measurement, {m['now']}")
    fig.tight_layout()
    fig.savefig(path, dpi=110)
    plt.close(fig)
