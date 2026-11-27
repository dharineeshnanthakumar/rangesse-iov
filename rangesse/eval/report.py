"""One self-contained HTML report of everything in results/ (E1 to E8, run notes, the latency
probe), for reading on screen or on paper.

    python -m rangesse.eval.report [--results results] [--out results/report.html]

Every number, table and chart comes from the CSV and JSON files in the results folder; nothing
is typed in by hand. A missing file is reported in its section. The page is one HTML file with
inline CSS and inline SVG charts drawn by matplotlib: no scripts, no external URLs, black and
white only (series differ by line style, marker shape, fill and hatching, never by colour).

Needs matplotlib (the ``report`` extra).
"""

from __future__ import annotations

import argparse
import csv
import datetime
import html
import io
import json
import math
import re
import subprocess
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import matplotlib
import numpy as np
from cycler import cycler
from matplotlib.axes import Axes
from matplotlib.figure import Figure

# --- Style ------------------------------------------------------------------------------------

STYLE: dict[str, Any] = {
    "font.family": "serif",
    "font.serif": ["Noto Serif", "DejaVu Serif", "Times New Roman", "Times", "serif"],
    "font.size": 9,
    "axes.titlesize": 9,
    "axes.labelsize": 9,
    "xtick.labelsize": 8,
    "ytick.labelsize": 8,
    "legend.fontsize": 8,
    "text.color": "black",
    "axes.edgecolor": "black",
    "axes.labelcolor": "black",
    "axes.facecolor": "white",
    "axes.prop_cycle": cycler(color=["black"]),
    "axes.grid": True,
    "axes.axisbelow": True,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "grid.color": "#cccccc",
    "grid.linewidth": 0.5,
    "grid.linestyle": "-",
    "xtick.color": "black",
    "ytick.color": "black",
    "figure.figsize": (6.5, 3.5),
    "figure.facecolor": "white",
    "figure.edgecolor": "white",
    "savefig.facecolor": "white",
    "savefig.edgecolor": "white",
    "legend.frameon": False,
    "lines.linewidth": 1.2,
    "lines.markersize": 5,
    "lines.color": "black",
    "patch.edgecolor": "black",
    "patch.force_edgecolor": True,
    "hatch.color": "black",
    "hatch.linewidth": 0.6,
    "errorbar.capsize": 2.5,
    "svg.fonttype": "none",  # text stays text, set in the page's serif font
    "svg.hashsalt": "rangesse-report",  # stable element ids, so reruns give the same file
}
MARKERS = ["o", "s", "^", "D", "v", "P"]
LINESTYLES = ["-", "--", ":", "-."]
# Bar fills: white, light grey, dark grey, then hatched white
FILLS: list[tuple[str, str]] = [
    ("white", ""),
    ("#d0d0d0", ""),
    ("#606060", ""),
    ("white", "////"),
    ("white", "xxxx"),
    ("white", "...."),
]
WIDE = (6.5, 3.5)


class Skip(Exception):
    """A chart or figure that the data cannot support; the message says why."""


# --- Data -------------------------------------------------------------------------------------


@dataclass
class Table:
    path: Path
    columns: list[str]
    rows: list[dict[str, str]]

    @property
    def name(self) -> str:
        return self.path.name

    def where(self, **match: str) -> list[dict[str, str]]:
        return [r for r in self.rows if all(r.get(k, "") == v for k, v in match.items())]


@dataclass
class Exp:
    key: str  # e.g. "E3_query"
    short: str  # "E3"
    heading: str
    table: Table | None
    meta: dict[str, Any] | None
    csv_path: Path
    json_path: Path
    extra: dict[str, Any] = field(default_factory=dict)


EXPERIMENTS: list[tuple[str, str]] = [
    ("E1_storage", "Storage cost"),
    ("E2_build", "Build, merge and ingest cost"),
    ("E3_query", "Query latency"),
    ("E4_fetch", "Fetch overhead"),
    ("E5_tradeoffs", "Delta and rekeying trade-offs"),
    ("E6_freshness", "Freshness, staging memory and first index (Phase 2)"),
    ("E7_location", "Location-scoped queries (Phase 2)"),
    ("E8_ingest", "Ingest throughput and envelope cost (Phase 2)"),
]

DESCRIPTIONS: dict[str, str] = {
    "E1_storage": (
        "Bytes stored per record for one batch index of n records: the I2 dictionary on the "
        "cloud, the I1 dictionary in remote mode, the prefix-count array the PCS keeps in local "
        "mode, the encrypted payloads, and the PCS directory. Entry counts are exact for a given "
        "n; the columns below say which counts were checked against a real build."
    ),
    "E2_build": (
        "Wall-clock cost of building one batch index of n records, of one merge at each level "
        "of a cascade, and of a stream of batches that are inserted, built and consolidated as "
        "the scheduler would, reported per record (insert, build, merge and their total)."
    ),
    "E3_query": (
        "Phase 1 query latency, split into PCS crypto, cloud work, transfer and the rest, "
        "against the range width R, the dataset size n and the number of active indexes k, on "
        "two backends (cloud in-process on SQLite, and over HTTP on localhost), with local and "
        "remote I1, and for k with both routing modes."
    ),
    "E4_fetch": (
        "Payloads fetched per true result, for fixed-width, uniform and realistic query "
        "workloads on datasets of increasing skew, with the two fetch policies: every rid in "
        "the I2 list (all_l2) or only live matches (live_only)."
    ),
    "E5_tradeoffs": (
        "The batching interval Delta against how long records wait in the PCS buffer, query "
        "cost at the end of a simulated hour, and build and merge totals; and the cost of a "
        "merge cascade with payload rekeying off and on."
    ),
    "E6_freshness": (
        "Phase 2 simulation on a grid of RSUs: how old a vehicle's newest visible record is "
        "against the RSU flush interval T, with and without reading RSU buffers at query time; "
        "staging memory per region and RSU buffer size against fleet size; and the simulated "
        "time until a region's first index for several n_min / k_min thresholds."
    ),
    "E7_location": (
        "Phase 2 location queries against the direct_ingest baseline (one partition, filtered "
        "to the same RSUs after decryption), per query point and per radius: indexes searched, "
        "entries returned, payloads fetched, rows, true results and latency, for windows that "
        "end in the past and that reach the present."
    ),
    "E8_ingest": (
        "Phase 2 ingest throughput (flush handling, then per-region builds) against the number "
        "of build workers and against the Phase 1 insert path, under two timing definitions, "
        "and the cost of sealing, opening and verifying one envelope."
    ),
}

DESCRIPTIONS.update(
    {
        "attack_A1": (
            "How much of each index's speed order the cloud rebuilds from the record sets its "
            "queries fetch, with a PQ-tree and with spectral seriation, against the number of "
            "queries it saw (docs/ATTACKS.md §3). Kendall's tau-b over touched records; the "
            "baseline, a random order, scores 0. Rows are means over seeds of the per-seed "
            "summary; per-seed rows are in results/attacks/A1.csv."
        ),
        "attack_A2": (
            "How close the cloud's speed estimates get, from A1's orders and a public speed "
            "prior, against guessing the prior median (docs/ATTACKS.md §4), per estimator, "
            "prior, orientation rule and scope."
        ),
        "attack_A3": (
            "Whether the cloud can tell that a vehicle known to have been in an area was "
            "speeding, across (n_min, k_min) and area types, against guessing from the public "
            "speeding rate (docs/ATTACKS.md §5)."
        ),
        "attack_A3_vehicles_per_index": (
            "Distinct vehicles per index for every (n_min, k_min) and area type, and how many "
            "vehicles were present in a region at once (sparse areas), before attacking."
        ),
        "attack_A3_indexing": (
            "How long records waited at the PCS before an index held them, and how many were "
            "still unindexed at the end, per (n_min, k_min) and area type; settings with too "
            "few indexes are reported here and not attacked."
        ),
        "attack_A6a": (
            "What an RSU learns from timing alone: each visit's speed from how long the vehicle "
            "stays in its serving zone, against guessing the prior median (docs/ATTACKS.md §6)."
        ),
        "attack_A6b": "The share of all queries whose timing each RSU learns from fetch_unsent.",
        "attack_A6c": (
            "COLLUSION EXPERIMENT: two neighbouring RSUs pool their views and link sessions "
            "across a handover, against picking at random among candidate sessions."
        ),
    }
)


GROUP_BY: dict[str, list[str]] = {
    "attack_A1": ["workload"],
    "attack_A2": ["workload", "prior"],
    "attack_A3": ["area_type", "workload"],
    "attack_A6b": ["workload"],
    "E2_build": ["part"],
    "E3_query": ["sweep"],
    "E4_fetch": ["skew"],
    "E5_tradeoffs": ["part"],
    "E6_freshness": ["part"],
    "E7_location": ["scope", "r_m"],
    "E8_ingest": ["part"],
}


def load_csv(path: Path) -> Table | None:
    if not path.exists():
        return None
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        rows = [dict(r) for r in reader]
        return Table(path, list(reader.fieldnames or []), rows)


def load_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    value = json.loads(path.read_text(encoding="utf-8"))
    return value if isinstance(value, dict) else None


def num(value: str | None) -> float | None:
    if value is None or value == "":
        return None
    try:
        x = float(value)
    except ValueError:
        return None
    return x if math.isfinite(x) else None


def col(rows: Iterable[dict[str, str]], name: str) -> list[float]:
    """A numeric column; Skip if any row lacks it."""
    out = []
    for r in rows:
        x = num(r.get(name))
        if x is None:
            raise Skip(f"the CSV has no numeric '{name}' value in every row needed")
        out.append(x)
    return out


def need(table: Table | None, *columns: str) -> Table:
    if table is None:
        raise Skip("the CSV file is missing")
    missing = [c for c in columns if c not in table.columns]
    if missing:
        raise Skip(f"the CSV has no column {', '.join(missing)}")
    return table


def fmt(x: float) -> str:
    """A computed number, rounded for reading (the tables keep the CSV's exact values)."""
    if x == 0:
        return "0"
    a = abs(x)
    if a >= 1000:
        return f"{x:,.0f}"
    if a >= 100:
        return f"{x:.0f}"
    if a >= 10:
        return f"{x:.1f}"
    if a >= 1:
        return f"{x:.2f}"
    return f"{x:.3g}"


def git_head(cwd: Path) -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None


# --- Charts -----------------------------------------------------------------------------------


def new_figure(size: tuple[float, float] = WIDE, ncols: int = 1, nrows: int = 1) -> Figure:
    return Figure(figsize=size)


def svg_of(fig: Figure) -> str:
    """The figure as an inline SVG element: no XML header, metadata or namespace URLs, and
    no fixed size (CSS scales it to the column)."""
    buf = io.StringIO()
    with matplotlib.rc_context(STYLE):
        fig.savefig(
            buf, format="svg", bbox_inches="tight", pad_inches=0.05, metadata={"Date": None}
        )
    s = buf.getvalue()
    s = s[s.index("<svg") :]
    s = re.sub(r"<metadata>.*?</metadata>", "", s, flags=re.S)
    s = re.sub(r'\s+xmlns(:\w+)?="[^"]*"', "", s)
    s = re.sub(r'(<svg\b[^>]*?)\s+width="[^"]*"', r"\1", s, count=1)
    s = re.sub(r'(<svg\b[^>]*?)\s+height="[^"]*"', r"\1", s, count=1)
    s = s.replace("<svg ", '<svg role="img" ', 1)
    return s.strip()


def end_labels(ax: Axes, items: Sequence[tuple[float, float, str]]) -> None:
    """Label each series at its last point, to the right of the axes, nudged apart so that
    no two labels overlap."""
    if not items:
        return
    fig = ax.figure
    dpi = fig.dpi
    gap = 1.25 * 8 * dpi / 72  # one label line, in pixels
    placed = sorted(
        ((ax.transData.transform((x, y))[1], x, y, text) for x, y, text in items),
        key=lambda t: t[0],
    )
    ys = [p[0] for p in placed]
    for i in range(1, len(ys)):
        ys[i] = max(ys[i], ys[i - 1] + gap)
    # Recentre the stack on the original positions if it drifted upwards
    shift = (sum(ys) - sum(p[0] for p in placed)) / len(ys)
    ys = [y - shift for y in ys]
    for i in range(1, len(ys)):
        ys[i] = max(ys[i], ys[i - 1] + gap)
    x_right = ax.get_xlim()[1]
    for (orig, _x, y, text), new in zip(placed, ys, strict=True):
        ax.annotate(
            text,
            xy=(x_right, y),
            xytext=(6, (new - orig) * 72 / dpi),
            textcoords="offset points",
            va="center",
            ha="left",
            fontsize=8,
            annotation_clip=False,
        )


def series(
    ax: Axes,
    x: Sequence[float],
    y: Sequence[float],
    i: int,
    label: str,
    *,
    linestyle: str | None = None,
    marker: str | None = None,
    filled: bool = True,
    yerr_upper: Sequence[float] | None = None,
) -> tuple[float, float, str]:
    ls = LINESTYLES[i % len(LINESTYLES)] if linestyle is None else linestyle
    mk = MARKERS[i % len(MARKERS)] if marker is None else marker
    face = "black" if filled else "white"
    ax.plot(
        x,
        y,
        linestyle=ls,
        marker=mk,
        color="black",
        markerfacecolor=face,
        label=label,
        clip_on=False,  # a point on the axis limit shows whole
    )
    if yerr_upper is not None:
        upper = [max(0.0, u - v) for u, v in zip(yerr_upper, y, strict=True)]
        ax.errorbar(
            x,
            y,
            yerr=[[0.0] * len(y), upper],
            fmt="none",
            ecolor="black",
            elinewidth=0.6,
            capsize=2.5,
        )
    return (x[-1], y[-1], label)


def bars(
    ax: Axes,
    x: Sequence[float],
    heights: Sequence[float],
    i: int,
    width: float,
    label: str,
    bottom: Sequence[float] | None = None,
    yerr_upper: Sequence[float] | None = None,
    horizontal: bool = False,
) -> None:
    face, hatch = FILLS[i % len(FILLS)]
    kw: dict[str, Any] = {
        "color": face,
        "edgecolor": "black",
        "hatch": hatch,
        "linewidth": 0.8,
        "label": label,
    }
    if horizontal:
        err = None
        if yerr_upper is not None:
            err = [
                [0.0] * len(heights),
                [max(0.0, u - h) for u, h in zip(yerr_upper, heights, strict=True)],
            ]
        ax.barh(
            x,
            heights,
            height=width,
            xerr=err,
            error_kw={"ecolor": "black", "elinewidth": 0.6},
            **kw,
        )
        return
    err = None
    if yerr_upper is not None:
        err = [
            [0.0] * len(heights),
            [max(0.0, u - h) for u, h in zip(yerr_upper, heights, strict=True)],
        ]
    ax.bar(
        x,
        heights,
        width=width,
        bottom=bottom,
        yerr=err,
        error_kw={"ecolor": "black", "elinewidth": 0.6},
        **kw,
    )


def log2_x(ax: Axes, values: Sequence[float]) -> None:
    ax.set_xscale("log", base=2)
    ticks = sorted(set(values))
    ax.set_xticks(ticks)
    ax.set_xticklabels([_pow2_label(v) for v in ticks])
    ax.minorticks_off()


def _pow2_label(v: float) -> str:
    e = math.log2(v)
    if e == int(e) and v >= 1024:
        return f"$2^{{{int(e)}}}$"
    return f"{v:g}"


def finish(ax: Axes, xlabel: str, ylabel: str) -> None:
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.grid(True, which="major", color="#cccccc", linewidth=0.5)


@dataclass
class Chart:
    svg: str
    caption: str


ChartFn = Callable[[Exp], tuple[Figure, str]]


def draw(exp: Exp, title: str, fn: ChartFn) -> Chart | str:
    """Run one chart function: a Chart, or the reason it was skipped."""
    try:
        with matplotlib.rc_context(STYLE):
            fig, caption = fn(exp)
            return Chart(svg_of(fig), caption)
    except Skip as exc:
        return f"Chart skipped ({title}): {exc}."
    except (KeyError, ValueError, ZeroDivisionError) as exc:
        return f"Chart skipped ({title}): the data does not support it ({exc})."


def source(exp: Exp) -> str:
    return f"Source: {exp.csv_path.name}."


# E1 ------------------------------------------------------------------------------------------


def e1_bytes(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "n", "i2_bytes_per_tuple", "i1_bytes_per_tuple_remote")
    rows = sorted(t.rows, key=lambda r: float(r["n"]))
    n = col(rows, "n")
    local = col(rows, "i2_bytes_per_tuple")
    remote = [a + b for a, b in zip(local, col(rows, "i1_bytes_per_tuple_remote"), strict=True)]
    fig = new_figure()
    ax = fig.subplots()
    labels = [
        series(ax, n, local, 0, "local I1 (I2 only)"),
        series(ax, n, remote, 1, "remote I1 (I2 + I1)", filled=False),
    ]
    log2_x(ax, n)
    finish(ax, "records per index, n (log$_2$ scale)", "index bytes per record (B)")
    end_labels(ax, labels)
    return fig, (
        f"{exp.short}: cloud index bytes per record against n. Local I1: I2 bytes per tuple; "
        "remote I1: I2 plus I1 bytes per tuple. Exact counts, no repeats. x axis log2. "
        + source(exp)
    )


def e1_ratio(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "n", "index_to_payload_local", "index_to_payload_remote")
    rows = sorted(t.rows, key=lambda r: float(r["n"]))
    n = col(rows, "n")
    fig = new_figure()
    ax = fig.subplots()
    labels = [
        series(ax, n, col(rows, "index_to_payload_local"), 0, "local I1"),
        series(ax, n, col(rows, "index_to_payload_remote"), 1, "remote I1", filled=False),
    ]
    log2_x(ax, n)
    finish(ax, "records per index, n (log$_2$ scale)", "index bytes / payload bytes")
    end_labels(ax, labels)
    return fig, (
        f"{exp.short}: index-to-payload byte ratio on the cloud against n, local and remote I1. "
        "x axis log2. " + source(exp)
    )


# E2 ------------------------------------------------------------------------------------------


def e2_build(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "n", "median_ms", "p95_ms")
    rows = sorted(t.where(part="build"), key=lambda r: float(r["n"]))
    if not rows:
        raise Skip("no build rows")
    n = col(rows, "n")
    fig = new_figure()
    ax = fig.subplots()
    series(
        ax,
        n,
        [v / 1000 for v in col(rows, "median_ms")],
        0,
        "median",
        yerr_upper=[v / 1000 for v in col(rows, "p95_ms")],
    )
    ax.set_yscale("log")
    log2_x(ax, n)
    finish(ax, "records in the batch, n (log$_2$ scale)", "build time (s, log scale)")
    return fig, (
        f"{exp.short}: time to build one batch index of n records; median, error bars up to "
        "p95. Log-log axes: n and time span more than two orders of magnitude. " + source(exp)
    )


def e2_merge(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "n", "level", "median_ms", "p95_ms")
    rows = sorted(t.where(part="merge"), key=lambda r: float(r["level"]))
    if not rows:
        raise Skip("no merge rows")
    fig = new_figure()
    ax = fig.subplots()
    x = list(range(len(rows)))
    bars(
        ax,
        x,
        [v / 1000 for v in col(rows, "median_ms")],
        1,
        0.6,
        "median",
        yerr_upper=[v / 1000 for v in col(rows, "p95_ms")],
    )
    ax.set_xticks(x)
    ax.set_xticklabels([f"level {r['level']}\nn = {r['n']}" for r in rows])
    finish(ax, "merge level (records in the merged index)", "merge time (s)")
    ax.grid(False, axis="x")
    return fig, (
        f"{exp.short}: time of one merge at each level of the cascade; median, error bars up "
        "to p95. " + source(exp)
    )


def e2_ingest(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "median_us_per_tuple")
    parts = ["ingest_insert", "ingest_build", "ingest_merge"]
    values = []
    for p in parts:
        rows = t.where(part=p)
        if not rows:
            raise Skip(f"no {p} row")
        values.append(col(rows, "median_us_per_tuple")[0])
    total_rows = t.where(part="ingest_total")
    fig = new_figure((6.5, 2.2))
    ax = fig.subplots()
    left = 0.0
    for i, (p, v) in enumerate(zip(parts, values, strict=True)):
        face, hatch = FILLS[i % len(FILLS)]
        ax.barh(
            [0],
            [v],
            left=[left],
            height=0.5,
            color=face,
            hatch=hatch,
            edgecolor="black",
            linewidth=0.8,
            label=p.replace("ingest_", ""),
        )
        left += v
    ax.set_yticks([])
    ax.grid(False, axis="y")
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=3)
    finish(ax, "cost per record (µs)", "")
    total = ""
    if total_rows:
        total = (
            " The ingest_total row's own median is "
            f"{fmt(col(total_rows, 'median_us_per_tuple')[0])} µs; medians of the parts need "
            "not add up to it."
        )
    return fig, (
        f"{exp.short}: per-record ingest cost over a stream of batches, split into insert, "
        f"build and merge (medians).{total} " + source(exp)
    )


# E3 ------------------------------------------------------------------------------------------

E3_SERIES = [("sqlite", "local"), ("sqlite", "remote"), ("http", "local"), ("http", "remote")]


def _e3_style(backend: str, mode: str) -> dict[str, Any]:
    return {
        "linestyle": "-" if backend == "sqlite" else "--",
        "marker": "o" if mode == "local" else "s",
        "filled": backend == "sqlite",
    }


def _e3_lines(exp: Exp, sweep: str, xcol: str, xlabel: str, log2: bool) -> tuple[Figure, str]:
    t = need(exp.table, "sweep", "backend", "i1_mode", xcol, "total_median_ms", "total_p95_ms")
    fig = new_figure((6.5, 3.8))
    ax = fig.subplots()
    labels = []
    xs_all: list[float] = []
    for backend, mode in E3_SERIES:
        rows = sorted(
            [
                r
                for r in t.where(sweep=sweep, backend=backend, i1_mode=mode)
                if r.get("route", "all") == "all"
            ],
            key=lambda r: float(r[xcol]),
        )
        if not rows:
            continue
        x = col(rows, xcol)
        xs_all += x
        labels.append(
            series(
                ax,
                x,
                col(rows, "total_median_ms"),
                0,
                f"{backend}, {mode} I1",
                yerr_upper=col(rows, "total_p95_ms"),
                **_e3_style(backend, mode),
            )
        )
    if not labels:
        raise Skip(f"no rows with sweep = {sweep}")
    ax.set_yscale("log")
    if log2:
        log2_x(ax, xs_all)
    else:
        ax.set_xscale("log")
        ticks = sorted(set(xs_all))
        ax.set_xticks(ticks)
        ax.set_xticklabels([f"{v:g}" for v in ticks])
        ax.minorticks_off()
    finish(ax, xlabel, "query latency (ms, log scale)")
    end_labels(ax, labels)
    return fig, (
        f"{exp.short}: median query latency, error bars up to p95; solid lines SQLite "
        "in-process, dashed HTTP on localhost; circles local I1, squares remote I1. Log y axis "
        "(latency spans more than two orders of magnitude)"
    )


def e3_vs_r(exp: Exp) -> tuple[Figure, str]:
    fig, cap = _e3_lines(exp, "R", "R", "range width R (log scale)", log2=False)
    n = max(col(need(exp.table).where(sweep="R"), "n"))
    return fig, f"{cap}; log x axis. Range width R at n = {fmt(n)}. {source(exp)}"


def e3_vs_n(exp: Exp) -> tuple[Figure, str]:
    fig, cap = _e3_lines(exp, "n", "n", "records, n (log$_2$ scale)", log2=True)
    r = col(need(exp.table).where(sweep="n"), "R")[0]
    return fig, f"{cap}; x axis log2. Dataset size n at R = {fmt(r)}. {source(exp)}"


def e3_vs_k(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "sweep", "backend", "i1_mode", "route", "k", "total_median_ms")
    fig = new_figure((6.5, 5.0))
    axes = fig.subplots(2, 2, sharex=True, sharey=True)
    used = 0
    for ax, (backend, mode) in zip(axes.flat, E3_SERIES, strict=True):
        labels = []
        for j, route in enumerate(("all", "scoped")):
            rows = sorted(
                t.where(sweep="k", backend=backend, i1_mode=mode, route=route),
                key=lambda r: float(r["k"]),
            )
            if not rows:
                continue
            used += 1
            labels.append(
                series(
                    ax,
                    col(rows, "k"),
                    col(rows, "total_median_ms"),
                    j,
                    f"route {route}",
                    filled=j == 0,
                )
            )
        ax.set_title(f"{backend}, {mode} I1")
        ax.set_yscale("log")
        ax.set_xscale("log", base=2)
        end_labels(ax, labels)
    if not used:
        raise Skip("no rows with sweep = k")
    ks = sorted(set(col(t.where(sweep="k"), "k")))
    for ax in axes.flat:
        ax.set_xticks(ks)
        ax.set_xticklabels([f"{v:g}" for v in ks])
        ax.minorticks_off()
        ax.grid(True, color="#cccccc", linewidth=0.5)
    for ax in axes[1]:
        ax.set_xlabel("active indexes, k (log$_2$ scale)")
    for ax in axes[:, 0]:
        ax.set_ylabel("latency (ms, log scale)")
    fig.subplots_adjust(wspace=0.45, hspace=0.35)
    n = col(t.where(sweep="k"), "n")[0]
    return fig, (
        f"{exp.short}: median query latency against the number of active indexes k (the same "
        f"n = {fmt(n)} records split into k batches, each query with one batch's time window), "
        "route all (solid, filled) vs scoped (dashed, open), one panel per backend and I1 mode. "
        "Log axes. " + source(exp)
    )


def e3_parts(exp: Exp) -> tuple[Figure, str]:
    t = need(
        exp.table,
        "sweep",
        "n",
        "backend",
        "i1_mode",
        "crypto_median_ms",
        "cs_median_ms",
        "transfer_median_ms",
    )
    rows_n = t.where(sweep="n")
    if not rows_n:
        raise Skip("no rows with sweep = n")
    n_max = max(col(rows_n, "n"))
    picked = []
    for backend, mode in E3_SERIES:
        rows = [
            r
            for r in rows_n
            if r["backend"] == backend and r["i1_mode"] == mode and float(r["n"]) == n_max
        ]
        if rows:
            picked.append((f"{backend}\n{mode} I1", rows[0]))
    if not picked:
        raise Skip("no rows at the largest n")
    parts = [
        ("crypto_median_ms", "PCS crypto"),
        ("cs_median_ms", "cloud (search and fetch)"),
        ("transfer_median_ms", "transfer"),
    ]
    fig = new_figure()
    ax = fig.subplots()
    x = list(range(len(picked)))
    bottom = [0.0] * len(picked)
    for i, (c, label) in enumerate(parts):
        h = [float(r[c]) for _, r in picked]
        bars(ax, x, h, i, 0.55, label, bottom=bottom)
        bottom = [b + v for b, v in zip(bottom, h, strict=True)]
    ax.set_xticks(x)
    ax.set_xticklabels([p[0] for p in picked])
    ax.grid(False, axis="x")
    ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1.0))
    finish(ax, "backend and I1 mode", "median time per query (ms)")
    return fig, (
        f"{exp.short}: median time per query spent in PCS crypto, at the cloud and in transfer, "
        f"at the largest n = {fmt(n_max)} (R as in the n sweep). Each segment is that part's own "
        "median, so the stack is not the median total; the remaining 'other' time is left out "
        "(see the table). " + source(exp)
    )


def probe_fits(probe: dict[str, Table]) -> list[tuple[str, float, float, float]]:
    """Per setup: (name, slope ms per payload, intercept ms, R²) over the timed passes."""
    out = []
    for name, t in sorted(probe.items()):
        rows = [r for r in t.rows if (num(r.get("rep")) or 0) >= 1]
        if len(rows) < 3:
            continue
        x = np.array(col(rows, "fetched"))
        y = np.array(col(rows, "ms"))
        if np.ptp(x) == 0:
            continue
        slope, intercept = np.polyfit(x, y, 1)
        pred = slope * x + intercept
        ss = float(((y - y.mean()) ** 2).sum())
        r2 = 1 - float(((y - pred) ** 2).sum()) / ss if ss else 1.0
        out.append((name, float(slope), float(intercept), r2))
    return out


def e3_probe(exp: Exp) -> tuple[Figure, str]:
    probe: dict[str, Table] = exp.extra.get("probe", {})
    if not probe:
        raise Skip("no latency probe output in results/probe_latency")
    fits = {f[0]: f for f in probe_fits(probe)}
    fig = new_figure((6.5, 4.0))
    ax = fig.subplots()
    labels = []
    caption_fits = []
    for i, (name, t) in enumerate(sorted(probe.items())):
        rows = [r for r in t.rows if (num(r.get("rep")) or 0) >= 1]
        x, y = col(rows, "fetched"), col(rows, "ms")
        ax.scatter(
            x,
            y,
            marker=MARKERS[i % len(MARKERS)],
            s=12,
            facecolors="white" if i % 2 else "black",
            edgecolors="black",
            linewidths=0.6,
        )
        if name in fits:
            _, slope, intercept, r2 = fits[name]
            xs = [0.0, max(x)]
            ax.plot(
                xs,
                [intercept + slope * v for v in xs],
                color="black",
                linestyle=LINESTYLES[i % len(LINESTYLES)],
                linewidth=0.9,
            )
            labels.append((xs[1], intercept + slope * xs[1], name))
            caption_fits.append(f"{name}: {fmt(slope * 1000)} µs per payload, R² = {r2:.3f}")
    finish(ax, "payloads fetched by the query", "query latency (ms)")
    end_labels(ax, labels)
    return fig, (
        f"{exp.short} supplement: per-query latency against payloads fetched, timed passes of "
        "the latency probe (each query run separately, after one warm-up pass); least-squares "
        "line per setup. " + "; ".join(caption_fits) + ". Source: results/probe_latency/*.csv."
    )


# E4 ------------------------------------------------------------------------------------------


def e4_overhead(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "skew", "R", "fetch_policy", "overhead")
    rows = [r for r in t.where(fetch_policy="all_l2") if r["R"] != ""]
    if not rows:
        raise Skip("no fixed-width all_l2 rows")
    skews = sorted({r["skew"] for r in rows}, key=float)
    fig = new_figure()
    ax = fig.subplots()
    labels = []
    xs: list[float] = []
    for i, s in enumerate(skews):
        sr = sorted([r for r in rows if r["skew"] == s], key=lambda r: float(r["R"]))
        x = col(sr, "R")
        xs += x
        labels.append(series(ax, x, col(sr, "overhead"), i, f"skew {s}", filled=i % 2 == 0))
    ax.set_xscale("log")
    ticks = sorted(set(xs))
    ax.set_xticks(ticks)
    ax.set_xticklabels([f"{v:g}" for v in ticks])
    ax.minorticks_off()
    finish(ax, "range width R (log scale)", "payloads fetched / true results")
    end_labels(ax, labels)
    return fig, (
        f"{exp.short}: fetch overhead (payloads fetched per true result, over the whole "
        "workload) against range width, one line per dataset skew, policy all_l2. Log x axis "
        "(R spans more than an order of magnitude). live_only is 1 by construction and not "
        "drawn. " + source(exp)
    )


def e4_workloads(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "skew", "workload", "fetch_policy", "overhead")
    skews = sorted({r["skew"] for r in t.rows}, key=float)
    fig = new_figure((6.5, 3.0))
    ax = fig.subplots()
    width = 0.38
    drawn = 0
    for i, w in enumerate(("uniform", "realistic")):
        vals = []
        for s in skews:
            rows = t.where(skew=s, workload=w, fetch_policy="all_l2")
            vals.append(float(rows[0]["overhead"]) if rows else float("nan"))
        if all(math.isnan(v) for v in vals):
            continue
        drawn += 1
        bars(ax, [j + (i - 0.5) * width for j in range(len(skews))], vals, i * 3, width, w)
    if not drawn:
        raise Skip("no uniform or realistic rows")
    ax.set_xticks(list(range(len(skews))))
    ax.set_xticklabels([f"skew {s}" for s in skews])
    ax.grid(False, axis="x")
    ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1.0))
    finish(ax, "dataset skew", "payloads fetched / true results")
    return fig, (
        f"{exp.short}: fetch overhead for the uniform (white) and realistic (hatched) "
        "workloads, policy all_l2, per dataset skew. " + source(exp)
    )


# E5 ------------------------------------------------------------------------------------------


def _delta_axis(ax: Axes, xs: Sequence[float]) -> None:
    ax.set_xscale("log")
    ax.set_xticks(list(xs))
    ax.set_xticklabels([f"{v:g}" for v in xs])
    ax.minorticks_off()


def e5_age(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "delta_s", "mean_buffer_age_s", "max_buffer_age_s")
    rows = sorted(t.where(part="delta"), key=lambda r: float(r["delta_s"]))
    if not rows:
        raise Skip("no delta rows")
    d = col(rows, "delta_s")
    fig = new_figure()
    ax = fig.subplots()
    labels = [
        series(ax, d, col(rows, "mean_buffer_age_s"), 0, "mean", linestyle="-", marker="o"),
        series(
            ax,
            d,
            col(rows, "max_buffer_age_s"),
            0,
            "maximum",
            linestyle="--",
            marker="s",
            filled=False,
        ),
    ]
    _delta_axis(ax, d)
    finish(ax, "batching interval Delta (s, log scale)", "time in the PCS buffer (s)")
    end_labels(ax, labels)
    return fig, (
        f"{exp.short}: time a record waits in the PCS buffer before its batch is built, mean "
        "(solid) and maximum (dashed; the CSV has no p95 for this), against Delta. Log x axis. "
        + source(exp)
    )


def e5_query(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "delta_s", "total_median_ms", "total_p95_ms")
    rows = sorted(t.where(part="delta"), key=lambda r: float(r["delta_s"]))
    if not rows:
        raise Skip("no delta rows")
    d = col(rows, "delta_s")
    fig = new_figure()
    ax = fig.subplots()
    labels = [
        series(ax, d, col(rows, "total_median_ms"), 0, "median", linestyle="-", marker="o"),
        series(
            ax, d, col(rows, "total_p95_ms"), 0, "p95", linestyle="--", marker="s", filled=False
        ),
    ]
    _delta_axis(ax, d)
    ax.set_ylim(bottom=0)
    finish(ax, "batching interval Delta (s, log scale)", "query latency (ms)")
    end_labels(ax, labels)
    return fig, (
        f"{exp.short}: query latency at the end of the run against Delta, median (solid) and "
        "p95 (dashed). Log x axis. " + source(exp)
    )


def e5_rekey(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "rekey_payloads", "merge_us_per_record")
    rows = t.where(part="rekey")
    if not rows:
        raise Skip("no rekey rows")
    rows = sorted(rows, key=lambda r: r["rekey_payloads"])
    fig = new_figure((6.5, 2.8))
    ax = fig.subplots()
    for i, r in enumerate(rows):
        bars(
            ax,
            [i],
            [float(r["merge_us_per_record"])],
            i * 3,
            0.5,
            "rekeying on" if r["rekey_payloads"] == "True" else "rekeying off",
        )
    ax.set_xticks(list(range(len(rows))))
    ax.set_xticklabels(
        ["rekeying on" if r["rekey_payloads"] == "True" else "rekeying off" for r in rows]
    )
    ax.grid(False, axis="x")
    finish(ax, "payload rekeying during merges", "merge time per record (µs)")
    return fig, (
        f"{exp.short}: merge cost per record for a whole merge cascade, with payload rekeying "
        "off (white) and on (hatched); median over the repeats. " + source(exp)
    )


# E6 ------------------------------------------------------------------------------------------


def e6_age(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "T_s", "mode", "median_age_s", "p95_age_s")
    fig = new_figure()
    ax = fig.subplots()
    labels = []
    for i, (mode, name) in enumerate(
        (("rsu_reads", "with RSU reads"), ("pcs_only", "without RSU reads"))
    ):
        rows = sorted(t.where(part="freshness", mode=mode), key=lambda r: float(r["T_s"]))
        if not rows:
            continue
        x = col(rows, "T_s")
        mk = "o" if i == 0 else "s"
        labels.append(
            series(
                ax,
                x,
                col(rows, "median_age_s"),
                0,
                f"{name}, median",
                linestyle="-",
                marker=mk,
                filled=i == 0,
            )
        )
        labels.append(
            series(
                ax,
                x,
                col(rows, "p95_age_s"),
                0,
                f"{name}, p95",
                linestyle="--",
                marker=mk,
                filled=i == 0,
            )
        )
    if not labels:
        raise Skip("no freshness rows")
    ts = sorted(set(col(t.where(part="freshness"), "T_s")))
    ax.set_xscale("log")
    ax.set_xticks(ts)
    ax.set_xticklabels([f"{v:g}" for v in ts])
    ax.minorticks_off()
    finish(ax, "RSU flush interval T (s, log scale)", "age of newest visible record (s)")
    end_labels(ax, labels)
    return fig, (
        f"{exp.short}: per vehicle, the age of its newest record a full-area query returns, "
        "against T; with RSU reads (filled circles) and without (open squares); median solid, "
        "p95 dashed. Log x axis (T spans more than an order of magnitude). " + source(exp)
    )


def e6_staging(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "vehicles", "max_staging_kb_per_region", "max_rsu_buffer_kb")
    rows = sorted(t.where(part="staging"), key=lambda r: float(r["vehicles"]))
    if not rows:
        raise Skip("no staging rows")
    v = col(rows, "vehicles")
    fig = new_figure()
    ax = fig.subplots()
    labels = [
        series(
            ax,
            v,
            col(rows, "max_staging_kb_per_region"),
            0,
            "PCS staging, max per region",
            linestyle="-",
            marker="o",
        ),
        series(
            ax,
            v,
            col(rows, "max_rsu_buffer_kb"),
            0,
            "RSU buffer, max",
            linestyle="--",
            marker="s",
            filled=False,
        ),
    ]
    log2_x(ax, v)
    ax.set_ylim(bottom=0)
    finish(ax, "vehicles (log$_2$ scale)", "memory (KB)")
    end_labels(ax, labels)
    return fig, (
        f"{exp.short}: largest PCS staging buffer per region and largest RSU buffer against "
        "fleet size (the CSV has maxima, not medians). x axis log2. " + source(exp)
    )


def e6_first(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "n_min", "k_min", "class", "median_first_index_s")
    rows = t.where(part="first_index")
    if not rows:
        raise Skip("no first_index rows")
    pairs = sorted(
        {(r["n_min"], r["k_min"]) for r in rows}, key=lambda p: (float(p[0]), float(p[1]))
    )
    fig = new_figure()
    ax = fig.subplots()
    width = 0.38
    for i, cls in enumerate(("quiet", "busy")):
        vals = []
        for n_min, k_min in pairs:
            rr = [
                r for r in rows if (r["n_min"], r["k_min"]) == (n_min, k_min) and r["class"] == cls
            ]
            vals.append(float(rr[0]["median_first_index_s"]) if rr else float("nan"))
        bars(
            ax,
            [j + (i - 0.5) * width for j in range(len(pairs))],
            vals,
            i * 3,
            width,
            f"{cls} regions",
        )
    ax.set_xticks(list(range(len(pairs))))
    ax.set_xticklabels([f"n_min = {a}\nk_min = {b}" for a, b in pairs])
    ax.grid(False, axis="x")
    ax.legend(loc="upper left")
    finish(ax, "batching thresholds", "time to first index (simulated s)")
    return fig, (
        f"{exp.short}: median simulated time until a region's first index, quiet regions "
        "(white) vs busy regions (hatched), per n_min / k_min pair. " + source(exp)
    )


# E7 ------------------------------------------------------------------------------------------


def e7_radius_rows(exp: Exp, window: str, mode: str) -> list[dict[str, str]]:
    t = need(exp.table, "scope", "mode", "window", "r_m")
    return sorted(t.where(scope="radius", mode=mode, window=window), key=lambda r: float(r["r_m"]))


def crossover(xs: Sequence[float], a: Sequence[float], b: Sequence[float]) -> float | None:
    """The first x where series a stops being below b (linear interpolation), or None."""
    d = [p - q for p, q in zip(a, b, strict=True)]
    for i in range(1, len(d)):
        if d[i - 1] < 0 <= d[i]:
            return xs[i - 1] + (xs[i] - xs[i - 1]) * (-d[i - 1]) / (d[i] - d[i - 1])
    return None


def _e7_chart(exp: Exp, column: str, ylabel: str, what: str) -> tuple[Figure, str]:
    need(exp.table, column)
    fig = new_figure((6.5, 3.8))
    ax = fig.subplots()
    labels = []
    crosses = []
    for window, filled in (("past", True), ("present", False)):
        loc = e7_radius_rows(exp, window, "location")
        base = e7_radius_rows(exp, window, "direct_ingest")
        if not loc or not base:
            continue
        r_loc, r_base = col(loc, "r_m"), col(base, "r_m")
        y_loc, y_base = col(loc, column), col(base, column)
        labels.append(
            series(
                ax, r_loc, y_loc, 0, f"location, {window}", linestyle="-", marker="o", filled=filled
            )
        )
        labels.append(
            series(
                ax,
                r_base,
                y_base,
                0,
                f"baseline, {window}",
                linestyle="--",
                marker="s",
                filled=filled,
            )
        )
        if r_loc == r_base:
            x = crossover(r_loc, y_loc, y_base)
            if x is not None:
                crosses.append((window, x))
                ax.axvline(x, color="black", linestyle=":", linewidth=0.8)
    if not labels:
        raise Skip("no per-radius rows for both modes")
    if crosses:
        ax.text(
            0.0,
            1.03,
            "Dotted lines, location reaches the baseline: "
            + "; ".join(f"{w} window r ~ {fmt(x)} m" for w, x in crosses),
            transform=ax.transAxes,
            fontsize=7.5,
            ha="left",
            va="bottom",
        )
    ax.set_ylim(bottom=0)
    finish(ax, "query radius r (m)", ylabel)
    end_labels(ax, labels)
    if crosses:
        cross_text = "; ".join(
            f"{w} window: location reaches the baseline at r ≈ {fmt(x)} m" for w, x in crosses
        )
    else:
        cross_text = "the location line stays below the baseline over the measured radii"
    return fig, (
        f"{exp.short}: {what} against radius, location query (solid, circles) vs direct_ingest "
        "baseline filtered to S (dashed, squares); window ending in the past (filled markers) "
        f"and reaching the present (open markers). Mean over the query points of each radius. "
        f"Crossover (dotted line, linear interpolation): {cross_text}. " + source(exp)
    )


def e7_payloads(exp: Exp) -> tuple[Figure, str]:
    return _e7_chart(
        exp,
        "mean_payloads_fetched",
        "payloads fetched per query",
        "mean payloads fetched per query",
    )


def e7_latency(exp: Exp) -> tuple[Figure, str]:
    fig, cap = _e7_chart(exp, "median_ms", "query latency (ms)", "median query latency")
    return fig, cap.replace(
        "Mean over the query points of each radius. ",
        "Median over every timed query of each radius. ",
    )


def e7_indexes(exp: Exp) -> tuple[Figure, str]:
    return _e7_chart(
        exp,
        "mean_indexes_searched",
        "indexes searched per query",
        "mean indexes searched per query",
    )


# E8 ------------------------------------------------------------------------------------------


def e8_workers(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "path", "timed", "build_workers", "records_per_s")
    rows = sorted(
        t.where(part="throughput", path="phase2", timed="separate"),
        key=lambda r: float(r["build_workers"]),
    )
    if not rows:
        raise Skip("no phase2 rows with timed = separate")
    w = col(rows, "build_workers")
    fig = new_figure()
    ax = fig.subplots()
    labels = [series(ax, w, col(rows, "records_per_s"), 0, "Phase 2", marker="o")]
    p1 = t.where(part="throughput", path="phase1", timed="separate")
    if p1:
        y = float(p1[0]["records_per_s"])
        ax.axhline(y, color="black", linestyle=":", linewidth=1.0)
        labels.append((w[-1], y, "Phase 1"))
    log2_x(ax, w)
    ax.set_ylim(bottom=0)
    finish(ax, "build workers (log$_2$ scale)", "records per second")
    end_labels(ax, labels)
    return fig, (
        f"{exp.short}: ingest throughput (records / (ingest_s + build_s), timed = separate: "
        "ingest everything, then build everything, no merges) against build workers; the "
        "dotted line is the Phase 1 insert path under the same definition. One run per point. "
        + source(exp)
    )


def e8_split(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "path", "timed", "records", "ingest_s", "build_s", "merge_s")
    picked = []
    for path, name in (("phase2", "Phase 2"), ("phase1", "Phase 1")):
        rows = t.where(part="throughput", path=path, timed="e2_ingest_total")
        if rows:
            picked.append((name, rows[0]))
    if not picked:
        raise Skip("no rows with timed = e2_ingest_total")
    fig = new_figure((6.5, 3.0))
    ax = fig.subplots()
    x = list(range(len(picked)))
    bottom = [0.0] * len(picked)
    for i, (c, label) in enumerate(
        (("ingest_s", "ingest"), ("build_s", "build"), ("merge_s", "merge"))
    ):
        h = [float(r[c]) / float(r["records"]) * 1e6 for _, r in picked]
        bars(ax, x, h, i, 0.5, label, bottom=bottom)
        bottom = [b + v for b, v in zip(bottom, h, strict=True)]
    ax.set_xticks(x)
    ax.set_xticklabels([p[0] for p in picked])
    ax.grid(False, axis="x")
    ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1.0))
    finish(ax, "ingest path", "cost per record (µs)")
    return fig, (
        f"{exp.short}: per-record ingest cost under E2's ingest_total definition (per batch: "
        "ingest, build everything staged, consolidate), split into ingest, build and merge: "
        "seconds in each part divided by records. The run with the median total. " + source(exp)
    )


def e8_envelope(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "part", "op", "median_us", "p95_us")
    rows = t.where(part="envelope")
    if not rows:
        raise Skip("no envelope rows")
    fig = new_figure((6.5, 2.8))
    ax = fig.subplots()
    y = list(range(len(rows)))
    bars(
        ax,
        y,
        col(rows, "median_us"),
        1,
        0.55,
        "median",
        yerr_upper=col(rows, "p95_us"),
        horizontal=True,
    )
    ax.set_yticks(y)
    ax.set_yticklabels([r["op"].replace("_", " ") for r in rows])
    ax.invert_yaxis()
    ax.grid(False, axis="y")
    finish(ax, "time per envelope (µs)", "")
    return fig, (
        f"{exp.short}: cost of one envelope operation; median, error bars up to p95. " + source(exp)
    )


def _ci(row: dict[str, str], col: str) -> float:
    v = num(row.get(f"{col}_ci95"))
    return 0.0 if v is None else v


def _ci_series(ax: Axes, x: Sequence[float], rows: Sequence[dict[str, str]], col: str, i: int,
               label: str, filled: bool = True) -> tuple[float, float, str]:  # fmt: skip
    y = col_of(rows, col)
    point = series(ax, x, y, i, label, filled=filled)
    ax.errorbar(x, y, yerr=[_ci(r, col) for r in rows], fmt="none", ecolor="black",
                elinewidth=0.6, capsize=2)  # fmt: skip
    return point


def col_of(rows: Sequence[dict[str, str]], name: str) -> list[float]:
    return col(rows, name)


def a1_tau(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "workload", "fetch_policy", "variant", "queries", "tau_pq",
             "tau_spectral")  # fmt: skip
    fig = new_figure((6.5, 3.6))
    axes = fig.subplots(1, 2, sharey=True)
    workloads_ = sorted({r["workload"] for r in t.rows})
    for ax, (column, title) in zip(axes, (("tau_pq", "PQ-tree"), ("tau_spectral", "spectral")),
                                   strict=True):  # fmt: skip
        labels = []
        for i, w in enumerate(workloads_):
            rows = sorted(t.where(workload=w, fetch_policy="all_l2", variant="main"),
                          key=lambda r: float(r["queries"]))  # fmt: skip
            if rows:
                labels.append(_ci_series(ax, col(rows, "queries"), rows, column, i, w,
                                         filled=i % 2 == 0))  # fmt: skip
        ax.set_xscale("log")
        ax.set_title(title)
        ax.set_ylim(0, 1)
        finish(
            ax, "queries the cloud saw (log scale)", "Kendall's tau-b" if column == "tau_pq" else ""
        )
        end_labels(ax, labels if column == "tau_spectral" else [])
    if not any(ax.lines for ax in axes):
        raise Skip("no all_l2 main rows")
    fig.subplots_adjust(wspace=0.1)
    return fig, (
        "A1: Kendall's tau-b of the recovered order over touched records against the number of "
        "queries the cloud saw, PQ-tree (neutral P-node layout) and spectral seriation; fetch "
        "policy all_l2, main setting; one line per workload. Mean over seeds, error bars 95% "
        "interval. Baseline (random order): 0. Log x axis. Source: A1_summary.csv."
    )


def a2_error(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "workload", "estimator", "prior", "orientation", "scope", "queries",
             "advantage_mae", "fetch_policy")  # fmt: skip
    fig = new_figure()
    ax = fig.subplots()
    labels = []
    for i, w in enumerate(sorted({r["workload"] for r in t.rows})):
        rows = sorted(
            t.where(workload=w, estimator="interval", prior="matched", orientation="workload_fit",
                    scope="touched", fetch_policy="all_l2"),
            key=lambda r: float(r["queries"]),
        )  # fmt: skip
        if rows:
            labels.append(_ci_series(ax, col(rows, "queries"), rows, "advantage_mae", i, w,
                                     filled=i % 2 == 0))  # fmt: skip
    if not labels:
        raise Skip("no interval-estimator rows")
    ax.axhline(0, color="black", linewidth=0.8)
    ax.set_xscale("log")
    finish(ax, "queries the cloud saw (log scale)", "error reduction over baseline (km/h)")
    end_labels(ax, labels)
    return fig, (
        "A2: mean absolute error of the baseline (the prior median) minus that of the attack, "
        "km/h, against queries; interval-averaged estimator, matched prior, workload-fit "
        "orientation, touched records, fetch policy all_l2; above 0 the attack beats the "
        "baseline. Mean over seeds, error bars 95% interval. Log x axis. Source: A2_summary.csv."
    )


def _a3_lines(exp: Exp, column: str, ylabel: str, what: str) -> tuple[Figure, str]:
    t = need(exp.table, "n_min", "k_min", "area_type", "workload", "fetch_policy", "variant",
             "definition", "area_class", column)  # fmt: skip
    fig = new_figure()
    ax = fig.subplots()
    labels = []
    for i, area in enumerate(("main", "sparse")):
        for j, policy in enumerate(("all_l2", "live_only")):
            rows = sorted(
                t.where(area_type=area, workload="realistic_limits", fetch_policy=policy,
                        variant="main", definition="limit", area_class="all"),
                key=lambda r: float(r["k_min"]),
            )  # fmt: skip
            if rows:
                p = _ci_series(ax, col(rows, "k_min"), rows, column, 2 * i + j,
                               f"{area}, {policy}", filled=j == 0)  # fmt: skip
                labels.append(p)
    if not labels:
        raise Skip("no realistic_limits rows")
    ax.axhline(0, color="black", linewidth=0.8)
    ks = sorted({float(r["k_min"]) for r in t.rows})
    ax.set_xticks(ks)
    ax.set_xticklabels([f"k={k:g}" for k in ks])
    finish(ax, "k_min (with its n_min)", ylabel)
    end_labels(ax, labels)
    return fig, (
        f"A3: {what} against k_min, per area type and fetch policy; realistic workload with "
        "speed-limit thresholds, speeding as over the road's limit, past windows on. Mean over "
        "seeds, error bars 95% interval. Source: A3_summary.csv."
    )


def a3_advantage(exp: Exp) -> tuple[Figure, str]:
    return _a3_lines(exp, "advantage", "accuracy minus baseline accuracy",
                     "attacker advantage (accuracy minus the prior-only baseline's)")  # fmt: skip


def a3_confident(exp: Exp) -> tuple[Figure, str]:
    what = "confident correct inferences of speeding (P >= 0.95 and speeding)"
    return _a3_lines(exp, "confident_correct_speeding", "share of targets", what)


def a6a_error(exp: Exp) -> tuple[Figure, str]:
    t = need(exp.table, "estimator", "mae", "baseline_mae")
    fig = new_figure((6.5, 2.8))
    ax = fig.subplots()
    names = [("main", "serving zone"), ("naive", "600 m (naive)")]
    vals = []
    for est, _label in names:
        rows = t.where(estimator=est)
        if rows:
            vals.append(sum(col(rows, "mae")) / len(rows))
    if not vals:
        raise Skip("no A6a rows")
    base = sum(col(t.rows, "baseline_mae")) / len(t.rows)
    labels = [*[n[1] for n in names][: len(vals)], "baseline (prior median)"]
    for i, v in enumerate([*vals, base]):
        bars(ax, [i], [v], i if i < 2 else 3, 0.6, labels[i])
    ax.set_xticks(list(range(len(labels))))
    ax.set_xticklabels(labels)
    ax.grid(False, axis="x")
    finish(ax, "estimator", "mean absolute error (km/h)")
    return fig, (
        "A6a: mean absolute error of each visit's estimated speed, averaged over RSUs (means over "
        "seeds), for the serving-zone estimator, the naive 600 m estimator and the baseline "
        "(the prior median). Source: A6a_summary.csv."
    )


CHARTS: dict[str, list[tuple[str, ChartFn]]] = {
    "attack_A1": [("tau-b against queries", a1_tau)],
    "attack_A2": [("error against queries", a2_error)],
    "attack_A3": [
        ("advantage against k_min", a3_advantage),
        ("confident inferences against k_min", a3_confident),
    ],
    "attack_A6a": [("dwell-time speed error", a6a_error)],
    "E1_storage": [("index bytes per record", e1_bytes), ("index-to-payload ratio", e1_ratio)],
    "E2_build": [
        ("build time vs n", e2_build),
        ("merge time per level", e2_merge),
        ("ingest cost split", e2_ingest),
    ],
    "E3_query": [
        ("latency vs R", e3_vs_r),
        ("latency vs n", e3_vs_n),
        ("latency vs k", e3_vs_k),
        ("time breakdown at the largest n", e3_parts),
        ("latency vs payloads (probe)", e3_probe),
    ],
    "E4_fetch": [
        ("overhead vs R", e4_overhead),
        ("uniform and realistic workloads", e4_workloads),
    ],
    "E5_tradeoffs": [
        ("buffer age vs Delta", e5_age),
        ("query time vs Delta", e5_query),
        ("merge cost with rekeying", e5_rekey),
    ],
    "E6_freshness": [
        ("newest-record age vs T", e6_age),
        ("staging memory vs fleet", e6_staging),
        ("time to first index", e6_first),
    ],
    "E7_location": [
        ("payloads vs radius", e7_payloads),
        ("latency vs radius", e7_latency),
        ("indexes searched vs radius", e7_indexes),
    ],
    "E8_ingest": [
        ("throughput vs workers", e8_workers),
        ("per-record cost split", e8_split),
        ("envelope operations", e8_envelope),
    ],
}


# --- Headline figures -------------------------------------------------------------------------


@dataclass
class Headline:
    label: str
    value: str
    definition: str
    exp: Exp


def headlines(exps: dict[str, Exp]) -> list[Headline | tuple[str, str, str]]:
    """Each entry is computed from the CSVs; one that cannot be is reported with the reason."""
    out: list[Headline | tuple[str, str, str]] = []

    def add(key: str, label: str, fn: Callable[[Exp], tuple[str, str]]) -> None:
        exp = exps[key]
        try:
            need(exp.table)
            value, definition = fn(exp)
            out.append(Headline(label, value, definition, exp))
        except (Skip, KeyError, ValueError, IndexError) as exc:
            out.append((label, f"not available: {exc}", exp.csv_path.name))

    def e6(exp: Exp) -> tuple[str, str]:
        t = need(exp.table)
        rows = t.where(part="freshness")
        t_max = max(col(rows, "T_s"))
        with_r = t.where(part="freshness", mode="rsu_reads", T_s=_raw(rows, "T_s", t_max))
        without = t.where(part="freshness", mode="pcs_only", T_s=_raw(rows, "T_s", t_max))
        return (
            f"{with_r[0]['median_age_s']} s with RSU reads vs {without[0]['median_age_s']} s "
            f"without (T = {fmt(t_max)} s)",
            "Median age of a vehicle's newest visible record at the largest flush interval T.",
        )

    def e7_pay(exp: Exp) -> tuple[str, str]:
        loc = e7_radius_rows(exp, "past", "location")
        base = e7_radius_rows(exp, "past", "direct_ingest")
        return (
            f"{loc[0]['mean_payloads_fetched']} (location) vs {base[0]['mean_payloads_fetched']}"
            f" (baseline) at r = {loc[0]['r_m']} m",
            "Mean payloads fetched per query at the smallest radius, window in the past.",
        )

    def e7_cross(exp: Exp) -> tuple[str, str]:
        loc = e7_radius_rows(exp, "past", "location")
        base = e7_radius_rows(exp, "past", "direct_ingest")
        x = crossover(col(loc, "r_m"), col(loc, "median_ms"), col(base, "median_ms"))
        value = "none in the measured radii" if x is None else f"r ≈ {fmt(x)} m"
        return value, (
            "Radius at which the location query's median latency reaches the baseline's "
            "(window in the past, linear interpolation between measured radii)."
        )

    def e8_cost(exp: Exp) -> tuple[str, str]:
        t = need(exp.table)
        p2 = t.where(part="throughput", path="phase2", timed="e2_ingest_total")[0]
        p1 = t.where(part="throughput", path="phase1", timed="e2_ingest_total")[0]
        return (
            f"{p2['us_per_record']} µs (Phase 2) vs {p1['us_per_record']} µs (Phase 1)",
            "Per-record ingest cost under E2's ingest_total definition (ingest, build and "
            "merge, per batch).",
        )

    def e8_env(exp: Exp) -> tuple[str, str]:
        r = need(exp.table).where(part="envelope", op="open_and_verify")[0]
        return (
            f"{r['median_us']} µs (p95 {r['p95_us']} µs)",
            "Time for the PCS to open (HPKE) and verify (Ed25519) one envelope.",
        )

    def e3_fit(exp: Exp) -> tuple[str, str]:
        fits = probe_fits(exp.extra.get("probe", {}))
        if fits:
            slopes = [f[1] * 1000 for f in fits]
            r2 = [f[3] for f in fits]
            return (
                f"{fmt(min(slopes))} to {fmt(max(slopes))} µs per payload "
                f"(R² {min(r2):.2f} to {max(r2):.2f})",
                "Least-squares slope of per-query latency against payloads fetched, per "
                "setup of the latency probe (results/probe_latency).",
            )
        t = need(exp.table)
        rows = [
            r
            for r in t.rows
            if r["backend"] == "sqlite" and r["i1_mode"] == "local" and r["sweep"] in ("R", "n")
        ]
        x, y = np.array(col(rows, "fetched_per_query")), np.array(col(rows, "total_median_ms"))
        slope = float(np.polyfit(x, y, 1)[0])
        return (
            f"{fmt(slope * 1000)} µs per payload",
            "Least-squares slope of median latency against mean payloads fetched, SQLite, "
            "local I1, R and n sweeps.",
        )

    def e1(exp: Exp) -> tuple[str, str]:
        rows = need(exp.table).rows
        big = max(rows, key=lambda r: float(r["n"]))
        return (
            f"{big['i2_bytes_per_tuple']} B (local I1); index / payload = "
            f"{big['index_to_payload_local']}",
            f"Cloud index (I2) bytes per record at the largest n = {big['n']}.",
        )

    def e2(exp: Exp) -> tuple[str, str]:
        r = need(exp.table).where(part="ingest_total")[0]
        return (
            f"{r['median_us_per_tuple']} µs per record (p95 {r['p95_us_per_tuple']})",
            "Phase 1 amortised ingest cost: insert, build and merge per record over a stream "
            "of batches.",
        )

    def e4(exp: Exp) -> tuple[str, str]:
        rows = [r for r in need(exp.table).where(fetch_policy="all_l2") if r["R"] != ""]
        o = col(rows, "overhead")
        return (
            f"{fmt(min(o))} to {fmt(max(o))}",
            "Payloads fetched per true result for fixed-width ranges, policy all_l2, over "
            "every skew and width.",
        )

    add("E6_freshness", "Newest-record age", e6)
    add("E7_location", "Payloads fetched, smallest radius", e7_pay)
    add("E7_location", "Latency crossover radius", e7_cross)
    add("E8_ingest", "Per-record ingest cost", e8_cost)
    add("E8_ingest", "Envelope open and verify", e8_env)
    add("E3_query", "Query cost per payload", e3_fit)
    add("E1_storage", "Index bytes per record", e1)
    add("E2_build", "Phase 1 ingest cost", e2)
    add("E4_fetch", "Fetch overhead (all_l2)", e4)
    return out


def _raw(rows: Sequence[dict[str, str]], column: str, value: float) -> str:
    """The CSV spelling of a numeric value in a column (so filters match exactly)."""
    for r in rows:
        if num(r.get(column)) == value:
            return r[column]
    raise KeyError(column)


# --- HTML -------------------------------------------------------------------------------------

CSS = """
:root { color-scheme: light; }
body { font-family: "Noto Serif", "DejaVu Serif", "Times New Roman", Times, serif;
  color: #000; background: #fff; max-width: 900px; margin: 2em auto; padding: 0 16px;
  line-height: 1.45; font-size: 15px; }
h1 { font-size: 1.6em; margin-bottom: 0.2em; }
h2 { font-size: 1.3em; border-bottom: 1px solid #000; padding-bottom: 0.15em; margin-top: 2em; }
h3 { font-size: 1.05em; margin-top: 1.4em; }
h4 { font-size: 0.95em; margin: 1.2em 0 0.3em; font-style: italic; font-weight: normal; }
a { color: #000; }
p.meta, .small { font-size: 0.9em; }
.note { border: 1px solid #000; padding: 0.4em 0.7em; margin: 0.8em 0; }
.skip { font-size: 0.9em; font-style: italic; margin: 0.6em 0; }
table { border-collapse: collapse; margin: 0.5em 0 1em; font-size: 0.8em; }
th, td { border: 1px solid #000; padding: 0.15em 0.4em; vertical-align: top; }
th { font-weight: bold; text-align: left; background: #fff; }
td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
table.dense { font-size: 0.68em; }
table.dense th, table.dense td { padding: 0.1em 0.25em; }
caption { caption-side: top; text-align: left; font-size: 0.9em; padding: 0.2em 0; }
table.data { width: 100%; }
.wide { overflow-x: auto; }
dl.cols { display: grid; grid-template-columns: max-content 1fr; gap: 0.15em 1em;
  font-size: 0.9em; margin: 0.5em 0; }
dl.cols dt { font-family: "DejaVu Sans Mono", monospace; font-size: 0.9em; }
dl.cols dd { margin: 0; }
figure { margin: 1.2em 0; break-inside: avoid; page-break-inside: avoid; }
figure svg { width: 100%; max-width: 640px; height: auto; display: block; margin: 0 auto; }
figcaption { font-size: 0.85em; margin-top: 0.3em; }
pre { font-family: "DejaVu Sans Mono", monospace; font-size: 0.72em; white-space: pre-wrap;
  word-break: break-all; border: 1px solid #000; padding: 0.5em; }
code { font-family: "DejaVu Sans Mono", monospace; font-size: 0.9em; }
ol.toc li { margin: 0.1em 0; }
@media print {
  body { max-width: none; margin: 0; font-size: 10.5pt; }
  section.exp, section.appendix, section.method { break-before: page; page-break-before: always; }
  table { page-break-inside: auto; }
  tr, figure { break-inside: avoid; page-break-inside: avoid; }
  thead { display: table-header-group; }
  h2, h3, h4 { break-after: avoid; page-break-after: avoid; }
  .wide { overflow: visible; }
  a { text-decoration: none; }
}
"""

HEADER_NAMES: dict[str, str] = {
    "n": "n",
    "R": "R",
    "k": "k",
    "r_m": "radius r (m)",
    "T_s": "T (s)",
    "delta_s": "Delta (s)",
    "lat": "lat (°)",
    "lon": "lon (°)",
    "lo": "lo (km/h)",
    "hi": "hi (km/h)",
    "i1_mode": "I1 mode",
    "cs_median_ms": "cloud median (ms)",
    "cs_p95_ms": "cloud p95 (ms)",
    "cs_ms": "cloud (ms)",
    "records_per_s": "records per s",
    "rsus_in_s": "RSUs in S",
    "mean_rsus_in_s": "mean RSUs in S",
    "i2_bytes_per_tuple": "I2 bytes per tuple (B)",
    "i1_bytes_per_tuple_remote": "I1 bytes per tuple, remote (B)",
    "i2_entries": "I2 entries",
    "i1_entries_remote": "I1 entries, remote",
    "c_array_bytes_local": "C array, local (B)",
    "payload_bytes_per_record": "payload per record (B)",
    "directory_bytes_per_record": "directory per record (B)",
    "directory_with_indexes_bytes_per_record": "directory with indexes per record (B)",
    "bytes_down_per_record": "bytes down per record (B)",
    "bytes_up_per_record": "bytes up per record (B)",
    "mean_staging_tuples_per_region": "mean staging tuples per region",
    "max_staging_tuples_per_region": "max staging tuples per region",
    "max_staging_kb_per_region": "max staging per region (KB)",
    "max_rsu_buffer_kb": "max RSU buffer (KB)",
    "records_per_region": "records per region",
    "median_first_index_s": "median first index (s)",
    "us_per_record": "per record (µs)",
    "merge_us_per_record": "merge per record (µs)",
    "median_us_per_tuple": "median per tuple (µs)",
    "p95_us_per_tuple": "p95 per tuple (µs)",
    "median_us": "median (µs)",
    "p95_us": "p95 (µs)",
    "gc_ms": "GC (ms)",
    "gc_runs": "GC runs",
    "gc_gen2": "GC gen-2 runs",
}
UNIT_TOKENS = {"ms": "ms", "us": "µs", "s": "s", "kb": "KB", "bytes": "B", "m": "m"}


def header(name: str) -> str:
    if name in HEADER_NAMES:
        return HEADER_NAMES[name]
    words = name.split("_")
    unit = None
    if len(words) > 1 and words[-1] in UNIT_TOKENS:
        unit = UNIT_TOKENS[words[-1]]
        words = words[:-1]
    text = " ".join(words)
    return f"{text} ({unit})" if unit else text


def esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def is_number(value: str) -> bool:
    return num(value) is not None or value.strip() in ("nan", "inf", "-inf")


DENSE_COLUMNS = 12  # more columns than this: a smaller font
SPLIT_COLUMNS = 20  # more than this: split into column blocks that repeat the key columns


def data_table(
    table: Table, group_by: Sequence[str] | None = None, keys: Sequence[str] = ()
) -> str:
    """Every row and column of a CSV. Rows are grouped (by first appearance) when group_by is
    given. In each group, a column with one value in every row is shown once, in the table's
    caption, and the other non-empty columns in the body, so no value is lost. A table with
    too many columns is split into blocks that repeat the key columns. Each body row carries
    data-row = "<file>:<1-based row number>"."""
    indexed = list(enumerate(table.rows, start=1))
    groups: list[tuple[str, list[tuple[int, dict[str, str]]]]] = []
    if group_by:
        seen: dict[tuple[str, ...], int] = {}
        for i, row in indexed:
            key = tuple(row.get(c, "") for c in group_by)
            if key not in seen:
                seen[key] = len(groups)
                title = ", ".join(
                    f"{header(c)} = {v if v else '(empty)'}"
                    for c, v in zip(group_by, key, strict=True)
                )
                groups.append((title, []))
            groups[seen[key]][1].append((i, row))
    else:
        groups = [("", indexed)]
    parts = []
    for title, rows in groups:
        cols = [c for c in table.columns if any(r.get(c, "") != "" for _, r in rows)]
        const = (
            [c for c in cols if len({r.get(c, "") for _, r in rows}) == 1] if len(rows) > 1 else []
        )
        varying = [c for c in cols if c not in const] or cols
        if varying is cols:
            const = []
        if title:
            parts.append(f"<h4>{esc(title)} ({len(rows)} rows)</h4>")
        caption = ""
        if const:
            same = "; ".join(f"{header(c)} = {rows[0][1].get(c, '')}" for c in const)
            caption = f"<caption>The same in every row: {esc(same)}.</caption>"
        blocks = [varying]
        if len(varying) > SPLIT_COLUMNS:
            key_cols = [c for c in keys if c in varying]
            rest = [c for c in varying if c not in key_cols]
            size = max(4, SPLIT_COLUMNS - len(key_cols))
            blocks = [key_cols + rest[j : j + size] for j in range(0, len(rest), size)]
        for b, block in enumerate(blocks, start=1):
            head = "".join(f"<th>{esc(header(c))}</th>" for c in block)
            body = []
            for i, row in rows:
                cells = []
                for c in block:
                    v = row.get(c, "")
                    cls = ' class="num"' if v and is_number(v) else ""
                    cells.append(f"<td{cls}>{esc(v)}</td>")
                body.append(f'<tr data-row="{esc(table.name)}:{i}">{"".join(cells)}</tr>')
            note = ""
            if len(blocks) > 1:
                note = f'<p class="small">Columns, part {b} of {len(blocks)}.</p>'
            dense = " dense" if len(block) > DENSE_COLUMNS else ""
            parts.append(
                f'{note}<div class="wide"><table class="data{dense}">{caption}'
                f"<thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table></div>"
            )
    return "\n".join(parts)


KEY_COLUMNS: dict[str, list[str]] = {
    "E3_query": ["sweep", "backend", "i1_mode", "route", "n", "R", "k"],
    "E5_tradeoffs": ["part", "delta_s", "rekey_payloads"],
    "E6_freshness": ["part", "T_s", "mode", "vehicles", "n_min", "k_min", "class"],
    "E7_location": ["scope", "mode", "window", "r_m", "point"],
    "E8_ingest": ["part", "path", "timed", "build_workers", "op"],
}


def _md_cell(text: str) -> str:
    first = text.split()[0] if text.split() else ""
    cls = ' class="num"' if is_number(first) else ""
    inner = re.sub(r"`([^`]+)`", r"<code>\1</code>", esc(text))
    return f"<td{cls}>{inner}</td>"


def markdown(text: str) -> str:
    """Enough Markdown for RUN_NOTES.md: paragraphs, bullet lists, tables, code, bold."""

    def inline(s: str) -> str:
        s = esc(s)
        s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
        return re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)

    out: list[str] = []
    lines = text.strip().splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.lstrip().startswith("|"):
            rows = []
            while i < len(lines) and lines[i].lstrip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
                    rows.append(cells)
                i += 1
            if rows:
                head = "".join(f"<th>{inline(c)}</th>" for c in rows[0])
                body = "".join("<tr>" + "".join(_md_cell(c) for c in r) + "</tr>" for r in rows[1:])
                out.append(f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
            continue
        if line.startswith("- "):
            items = []
            while i < len(lines) and lines[i].startswith("- "):
                item = lines[i][2:]
                i += 1
                while i < len(lines) and lines[i].startswith("  ") and lines[i].strip():
                    item += " " + lines[i].strip()
                    i += 1
                items.append(f"<li>{inline(item)}</li>")
            out.append(f"<ul>{''.join(items)}</ul>")
            continue
        para = [line.strip()]
        i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].startswith(("- ", "|")):
            para.append(lines[i].strip())
            i += 1
        out.append(f"<p>{inline(' '.join(para))}</p>")
    return "\n".join(out)


def run_notes_for(short: str, notes_md: str | None) -> str:
    """The parts of RUN_NOTES.md that name this experiment: its table row and its bullets."""
    if not notes_md:
        return ""
    pat = re.compile(rf"\b{re.escape(short)}\b")
    lines = notes_md.splitlines()
    table_head = None
    rows = []
    for line in lines:
        if line.lstrip().startswith("|"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if table_head is None:
                table_head = cells
            elif cells and pat.fullmatch(cells[0]):
                rows.append(cells)
    bullets = []
    text = "\n".join(lines)
    for m in re.finditer(r"^- (.+(?:\n  .+)*)", text, re.M):
        item = " ".join(s.strip() for s in m.group(1).splitlines())
        if pat.search(item):
            bullets.append(item)
    if not rows and not bullets:
        return ""
    md = []
    if rows and table_head:
        md.append("| " + " | ".join(table_head) + " |")
        md.append("|" + " --- |" * len(table_head))
        md += ["| " + " | ".join(r) + " |" for r in rows]
        md.append("")
    md += [f"- {b}" for b in bullets]
    return (
        "<h3>Run notes</h3>\n"
        + markdown("\n".join(md))
        + ('\n<p class="small">From RUN_NOTES.md.</p>')
    )


def seeds_text(seeds: Any) -> str:
    """Seeds from the metadata, without the full dataset descriptions."""
    if not isinstance(seeds, dict):
        return esc(json.dumps(seeds))
    parts = []
    for k, v in seeds.items():
        if isinstance(v, dict):
            parts.append(f"{k}: {v.get('seed', json.dumps(v))}")
        elif isinstance(v, list):
            vals = [x.get("seed") if isinstance(x, dict) else x for x in v]
            parts.append(f"{k}: {', '.join(str(x) for x in sorted(set(map(str, vals))))}")
        else:
            parts.append(f"{k}: {v}")
    return esc("; ".join(parts)) if parts else "none recorded"


def machine_text(env: dict[str, Any]) -> str:
    bits = [str(env.get("cpu") or "CPU unknown")]
    if env.get("cpu_count"):
        bits.append(f"{env['cpu_count']} logical CPUs")
    if env.get("platform"):
        bits.append(str(env["platform"]))
    if env.get("python"):
        bits.append(f"Python {env['python']}")
    if env.get("sqlite"):
        bits.append(f"SQLite {env['sqlite']}")
    if env.get("work_dir_filesystem"):
        bits.append(f"databases on {env['work_dir_filesystem']}")
    return "; ".join(bits)


def stale_note(meta: dict[str, Any] | None, head: str | None) -> str:
    if meta is None:
        return ""
    commit = (meta.get("environment") or {}).get("git_commit")
    if not commit:
        return '<div class="note">No git commit recorded for this run; to be rerun.</div>'
    if head is None:
        return (
            f'<div class="note">Ran on commit {esc(commit[:7])}; the current commit is unknown, '
            "so whether this run is current cannot be checked.</div>"
        )
    if commit != head:
        return f'<div class="note">Ran on older code (commit {esc(commit[:7])}); to be rerun.</div>'
    return ""


def is_stale(meta: dict[str, Any] | None, head: str | None) -> bool:
    commit = ((meta or {}).get("environment") or {}).get("git_commit")
    return not commit or (head is not None and commit != head)


def run_info(meta: dict[str, Any]) -> str:
    env = meta.get("environment") or {}
    if "repeats" in meta:
        repeats = f"{meta.get('repeats', '')}, {meta.get('warmup', '')}"
    elif isinstance(meta.get("passes"), dict):
        passes = meta["passes"]
        repeats = f"{passes.get('timed', '')}, {passes.get('warmup', '')} (passes over the queries)"
    else:
        repeats = "not recorded"
    backends = list(meta.get("backends") or [])
    if not backends and isinstance(meta.get("setups"), list):
        backends = sorted({str(s.get("backend")) for s in meta["setups"] if isinstance(s, dict)})
    rows = [
        ("Run started", meta.get("started", "")),
        ("Wall-clock duration", f"{meta.get('duration_s', '')} s"),
        ("Profile", meta.get("profile", "")),
        ("Repeats, warm-up", repeats),
        ("Commit", (env.get("git_commit") or "not recorded")[:12]),
        ("Machine", machine_text(env)),
        ("Backend", ", ".join(backends) or "not recorded"),
        ("Seeds", seeds_text(meta.get("seeds"))),
    ]
    body = "".join(
        f"<tr><th>{esc(k)}</th><td>{esc(v) if k != 'Seeds' else v}</td></tr>" for k, v in rows
    )
    return f"<table>{body}</table>"


def section(exp: Exp, head: str | None, notes_md: str | None) -> str:
    out = [
        f'<section class="exp" id="{exp.key}">',
        f"<h2>{esc(exp.short)}. {esc(exp.heading)}</h2>",
    ]
    missing = [p.name for p in (exp.csv_path, exp.json_path) if not p.exists()]
    if missing:
        out.append(
            f'<div class="note">Not found in the results folder: {esc(", ".join(missing))}.'
            " The parts of this section that need it are left out.</div>"
        )
    out.append(stale_note(exp.meta, head))
    out.append(f"<p>{esc(DESCRIPTIONS.get(exp.key, ''))}</p>")
    if exp.meta:
        if exp.meta.get("title"):
            out.append(
                f'<p class="small">Experiment title in the metadata: '
                f"<em>{esc(exp.meta['title'])}</em>.</p>"
            )
        out.append(run_info(exp.meta))
        cols = exp.meta.get("columns") or {}
        if cols:
            out.append(
                '<h3>Columns</h3><dl class="cols">'
                + "".join(f"<dt>{esc(k)}</dt><dd>{esc(v)}</dd>" for k, v in cols.items())
                + "</dl>"
            )
        notes = exp.meta.get("notes") or []
        if notes:
            out.append(
                "<h3>Notes from the run</h3><ul>"
                + "".join(f"<li>{esc(n)}</li>" for n in notes)
                + "</ul>"
            )
    rn = run_notes_for(exp.short, notes_md)
    if rn:
        out.append(rn)
    if exp.table is not None:
        out.append("<h3>Charts</h3>")
        number = 0
        for title, fn in CHARTS.get(exp.key, []):
            result = draw(exp, title, fn)
            if isinstance(result, Chart):
                number += 1
                out.append(
                    f"<figure>{result.svg}<figcaption><strong>Figure {exp.short}.{number}."
                    f"</strong> {esc(result.caption)}</figcaption></figure>"
                )
            else:
                out.append(f'<p class="skip">{esc(result)}</p>')
        out.append(f"<h3>Data ({esc(exp.table.name)}, {len(exp.table.rows)} rows)</h3>")
        out.append(data_table(exp.table, GROUP_BY.get(exp.key), KEY_COLUMNS.get(exp.key, ())))
    probe = exp.extra.get("probe")
    if probe:
        out.append("<h3>Latency probe data (results/probe_latency)</h3>")
        stale = stale_note(exp.extra.get("probe_meta"), head)
        if stale:
            out.append(stale.replace("Ran on", "The probe ran on"))
        if exp.extra.get("probe_meta"):
            out.append(run_info(exp.extra["probe_meta"]))
        out.append(
            '<p class="small">Each row is one query run; rep 0 is the warm-up pass, '
            "not used in the fit. cloud (ms) is summed over parallel indexes.</p>"
        )
        for _name, t in sorted(probe.items()):
            out.append(f"<h4>{esc(t.name)} ({len(t.rows)} rows)</h4>")
            out.append(data_table(t, None, ["rep", "pos", "query"]))
    out.append("</section>")
    return "\n".join(x for x in out if x)


def method_section(exps: dict[str, Exp], head: str | None, notes_md: str | None) -> str:
    metas = [(e, e.meta) for e in exps.values() if e.meta]
    out = ['<section class="method" id="method">', "<h2>Method and caveats</h2>"]
    out.append(
        "<p>Timed samples use Python's <code>time.perf_counter</code>. Each timed point runs "
        "warm-up iterations first (not recorded), then the configured number of repeats; tables "
        "report the median and the 95th percentile (p95) of the timed samples. The repeats and "
        "warm-up per experiment, and when each ran, are below.</p>"
    )
    rows = []
    for e, m in metas:
        env = m.get("environment") or {}
        commit = (env.get("git_commit") or "")[:7] or "not recorded"
        rows.append(
            f"<tr><td>{esc(e.short)}</td><td>{esc(m.get('profile', ''))}</td>"
            f'<td class="num">{esc(m.get("repeats", ""))}</td>'
            f'<td class="num">{esc(m.get("warmup", ""))}</td><td>{esc(m.get("started", ""))}</td>'
            f'<td class="num">{esc(m.get("duration_s", ""))}</td><td>{esc(commit)}</td>'
            f"<td>{'yes' if is_stale(m, head) else 'no'}</td></tr>"
        )
    out.append(
        "<table><thead><tr><th>Experiment</th><th>Profile</th><th>Repeats</th><th>Warm-up</th>"
        "<th>Started</th><th>Wall clock (s)</th><th>Commit</th><th>Older than HEAD</th></tr>"
        f"</thead><tbody>{''.join(rows)}</tbody></table>"
    )
    stale = [e.short for e, m in metas if is_stale(m, head)]
    if head:
        out.append(
            f"<p>Current HEAD is {esc(head[:7])}. "
            + (
                f"Ran on older code: {esc(', '.join(stale))}. "
                if stale
                else "Every experiment ran on the current commit. "
            )
            + "Older code means the commit differs; it does not by itself mean the measured "
            "code changed.</p>"
        )
    caveats: list[str] = []
    for _e, m in metas:
        for n in m.get("notes") or []:
            if "localhost" in n and n not in caveats:
                caveats.append(n)
    for _e, m in metas:
        r = m.get("randomness")
        if r and f"Randomness: {r}." not in caveats:
            caveats.append(f"Randomness: {r}.")
    data_meta = None
    for _e, m in metas:
        d = (m.get("seeds") or {}).get("data")
        if isinstance(d, dict):
            data_meta = d
            break
    if data_meta:
        desc = ", ".join(f"{k} = {v}" for k, v in data_meta.items() if k != "n")
        caveats.append(f"Synthetic speed data (E1 to E5), from the generator: {desc}.")
    for key in ("E6_freshness", "E7_location"):
        m2 = exps[key].meta
        if m2 and m2.get("notes"):
            caveats.append(f"{exps[key].short} layout: {m2['notes'][0]}")
    fs = {str((m.get("environment") or {}).get("work_dir_filesystem")) for _, m in metas}
    caveats.append(f"Databases were on: {', '.join(sorted(fs))}.")
    out.append("<ul>" + "".join(f"<li>{esc(c)}</li>" for c in caveats) + "</ul>")
    if notes_md:
        out.append("<h3>Run notes (RUN_NOTES.md)</h3>")
        out.append(markdown(notes_md))
    out.append("</section>")
    return "\n".join(out)


def appendix(exps: dict[str, Exp]) -> str:
    out = ['<section class="appendix" id="appendix">', "<h2>Appendix: run metadata</h2>"]
    for e in exps.values():
        out.append(f"<h3>{esc(e.json_path.name)}</h3>")
        if e.meta is None:
            out.append("<p>Not found.</p>")
        else:
            out.append(f"<pre>{esc(json.dumps(e.meta, indent=2))}</pre>")
        if e.extra.get("probe_meta"):
            out.append("<h3>probe_latency/probe_latency.json</h3>")
            out.append(f"<pre>{esc(json.dumps(e.extra['probe_meta'], indent=2))}</pre>")
    out.append("</section>")
    return "\n".join(out)


ATTACKS: list[tuple[str, str]] = [
    ("A1", "Attack A1: order reconstruction (cloud)"),
    ("A2", "Attack A2: value reconstruction (cloud)"),
    ("A3", "Attack A3: per-vehicle inference (cloud)"),
    ("A3_vehicles_per_index", "Attack A3: distinct vehicles per index"),
    ("A3_indexing", "Attack A3: time to indexing"),
    ("A6a", "Attack A6a: speed from dwell time (RSU)"),
    ("A6b", "Attack A6b: query timing disclosure (RSU)"),
    ("A6c", "Attack A6c: linking across RSUs (collusion experiment)"),
]


def _attack_meta(meta: dict[str, Any] | None) -> dict[str, Any] | None:
    """The attack runner's metadata, in the fields the report reads."""
    if meta is None:
        return None
    seeds = meta.get("seeds") or []
    return {
        **meta,
        "title": meta.get("attack", ""),
        "repeats": len(seeds),
        "warmup": 0,
        "duration_s": meta.get("runtime_s", ""),
        "backends": ["in-process simulation (rangesse.sim), cloud on memory storage"],
        "environment": {
            "git_commit": meta.get("git_commit"),
            "python": meta.get("python"),
            "platform": meta.get("machine"),
        },
        "seeds": {"seeds": ", ".join(str(s) for s in seeds)},
        "columns": {
            "*_ci95": "half-width of the 95% confidence interval over seeds (Student t, n - 1 df)",
            "seeds": "seeds behind each row",
        },
    }


def load_all(results: Path) -> dict[str, Exp]:
    exps: dict[str, Exp] = {}
    for key, heading in EXPERIMENTS:
        csv_path, json_path = results / f"{key}.csv", results / f"{key}.json"
        exps[key] = Exp(
            key,
            key.split("_")[0],
            heading,
            load_csv(csv_path),
            load_json(json_path),
            csv_path,
            json_path,
        )
    for name, heading in ATTACKS:
        csv_path = results / "attacks" / f"{name}_summary.csv"
        json_path = results / "attacks" / f"{name}.json"
        table = load_csv(csv_path)
        if table is None:
            continue
        exps[f"attack_{name}"] = Exp(
            f"attack_{name}", name, heading, table, _attack_meta(load_json(json_path)),
            csv_path, json_path,
        )  # fmt: skip
    probe_dir = results / "probe_latency"
    if probe_dir.is_dir():
        probe = {p.stem: t for p in sorted(probe_dir.glob("*.csv")) if (t := load_csv(p))}
        if probe:
            exps["E3_query"].extra["probe"] = probe
            exps["E3_query"].extra["probe_meta"] = load_json(probe_dir / "probe_latency.json")
    return exps


def build(results: Path, today: datetime.date | None = None, head: str | None = None) -> str:
    """The page. ``head`` is the current git commit, read from git when not given."""
    exps = load_all(results)
    head = head or git_head(results.resolve().parent) or git_head(Path.cwd())
    notes_path = results / "RUN_NOTES.md"
    notes_md = notes_path.read_text(encoding="utf-8") if notes_path.exists() else None
    metas = [e.meta for e in exps.values() if e.meta]
    machines = sorted({machine_text(m.get("environment") or {}) for m in metas})
    date = (today or datetime.date.today()).isoformat()
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>Range-SSE evaluation report</title>",
        f"<style>{CSS}</style></head><body>",
        "<header>",
        "<h1>Range-searchable encryption with edge-assisted ingest: evaluation report</h1>",
        f'<p class="meta">Generated {esc(date)} from the files in '
        f"<code>{esc(results.name)}/</code>. "
        f"Current git commit: {esc(head[:12] if head else 'unknown')}. "
        f"Machine: {esc('; '.join(machines) if machines else 'not recorded')}.</p>",
        "<p>The experiments measure a dynamic range-searchable encrypted store for vehicle "
        "speed records. E1 to E5 cover the Phase 1 scheme: storage per record, index build and "
        "merge cost, query latency, payload fetch overhead, and the batching and rekeying "
        "trade-offs. E6 to E8 cover Phase 2, where vehicles send sealed records through "
        "roadside units (RSUs) that the server indexes per region: how fresh query results are, "
        "how location-scoped queries compare with a single-partition baseline, and ingest "
        "throughput. Every number, table and chart below is computed from the result files; "
        "sections whose runs predate the current code say so.</p>",
        "</header>",
        '<nav><h2>Contents</h2><ol class="toc">',
        '<li><a href="#headline">Headline figures</a></li>',
    ]
    for e in exps.values():
        parts.append(f'<li><a href="#{e.key}">{esc(e.short)}. {esc(e.heading)}</a></li>')
    parts += [
        '<li><a href="#method">Method and caveats</a></li>',
        '<li><a href="#appendix">Appendix: run metadata</a></li>',
        "</ol></nav>",
    ]
    parts.append('<section id="headline"><h2>Headline figures</h2>')
    rows = []
    for h in headlines(exps):
        if isinstance(h, Headline):
            stale = " (older code)" if is_stale(h.exp.meta, head) else ""
            rows.append(
                f"<tr><td>{esc(h.label)}</td><td>{esc(h.value)}</td><td>{esc(h.definition)}</td>"
                f'<td><a href="#{h.exp.key}">{esc(h.exp.short)}</a>, {esc(h.exp.csv_path.name)}'
                f"{esc(stale)}</td></tr>"
            )
        else:
            label, reason, src = h
            rows.append(
                f"<tr><td>{esc(label)}</td><td>{esc(reason)}</td><td></td><td>{esc(src)}</td></tr>"
            )
    parts.append(
        "<table><thead><tr><th>Figure</th><th>Value</th><th>Definition</th><th>Source</th></tr>"
        f"</thead><tbody>{''.join(rows)}</tbody></table></section>"
    )
    for e in exps.values():
        parts.append(section(e, head, notes_md))
    parts.append(method_section(exps, head, notes_md))
    parts.append(appendix(exps))
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HTML report of the evaluation results")
    parser.add_argument("--results", default="results", help="results folder (default results)")
    parser.add_argument("--out", help="output file (default RESULTS/report.html)")
    args = parser.parse_args(argv)
    results = Path(args.results)
    out = Path(args.out) if args.out else results / "report.html"
    page = build(results)
    out.write_text(page, encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size / 1024:.0f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
