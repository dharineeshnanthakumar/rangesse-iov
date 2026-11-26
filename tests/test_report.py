"""The HTML report (rangesse.eval.report), built from a small fixture results folder: trimmed
copies of real result files, a latency probe CSV, run notes, and no E5 files at all."""

from __future__ import annotations

import csv
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from rangesse.eval import report

FIXTURE = Path(__file__).parent / "data" / "report_results"


HEAD = "f" * 40  # a current commit that no fixture run was made on


@pytest.fixture(scope="module")
def page() -> str:
    return report.build(FIXTURE, head=HEAD)


def test_main_writes_the_page(tmp_path: Path) -> None:
    out = tmp_path / "report.html"
    assert report.main(["--results", str(FIXTURE), "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert text.startswith("<!DOCTYPE html>") and text.rstrip().endswith("</html>")


def test_a_run_on_the_current_commit_has_no_staleness_note(tmp_path: Path) -> None:
    commit = report.load_json(FIXTURE / "E8_ingest.json")["environment"]["git_commit"]  # type: ignore[index]
    page = report.build(FIXTURE, head=commit)
    e8 = page.split('id="E8_ingest"')[1].split("</section>")[0]
    assert "to be rerun" not in e8
    e1 = page.split('id="E1_storage"')[1].split("</section>")[0]
    assert "Ran on older code (commit 76b7a05); to be rerun." in e1
    unknown = report.stale_note({"environment": {"git_commit": commit}}, None)
    assert "current commit is unknown" in unknown


class Rows(HTMLParser):
    """Every <tr data-row> with its cell texts and its table's caption."""

    def __init__(self) -> None:
        super().__init__()
        self.rows: dict[str, list[tuple[list[str], str]]] = {}
        self._caption: list[str] = []
        self._in_caption = False
        self._row: str | None = None
        self._cells: list[str] = []
        self._cell: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "table":
            self._caption = []
        elif tag == "caption":
            self._in_caption = True
        elif tag == "tr":
            self._row = dict(attrs).get("data-row")
            self._cells = []
        elif tag == "td" and self._row is not None:
            self._cell = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "caption":
            self._in_caption = False
        elif tag == "td" and self._cell is not None:
            self._cells.append("".join(self._cell))
            self._cell = None
        elif tag == "tr" and self._row is not None:
            caption = "".join(self._caption)
            self.rows.setdefault(self._row, []).append((self._cells, caption))
            self._row = None

    def handle_data(self, data: str) -> None:
        if self._in_caption:
            self._caption.append(data)
        if self._cell is not None:
            self._cell.append(data)


def csv_files() -> list[Path]:
    return (
        sorted(FIXTURE.glob("*.csv"))
        + sorted((FIXTURE / "probe_latency").glob("*.csv"))
        + sorted((FIXTURE / "attacks").glob("*_summary.csv"))
    )


def test_every_csv_row_and_value_is_in_the_page(page: str) -> None:
    parser = Rows()
    parser.feed(page)
    checked = 0
    for path in csv_files():
        with open(path, newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        assert rows, path
        for i, row in enumerate(rows, start=1):
            found = parser.rows.get(f"{path.name}:{i}")
            assert found, f"{path.name} row {i} is not in the page"
            cells = {c for cells, _ in found for c in cells}
            captions = " ".join(cap for _, cap in found)
            for column, value in row.items():
                if value == "":
                    continue
                # A value is in the row's cells, or (one value for the whole group) in its
                # table's caption as "<header> = <value>"
                assert value in cells or f"= {value}" in captions, (path.name, i, column, value)
            checked += 1
    assert checked > 100
    # And no row of a missing CSV is invented
    assert not any(key.startswith("E5_tradeoffs.csv") for key in parser.rows)


GREY_HEX = re.compile(r"#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b")
ALLOWED_WORDS = {"none", "black", "white", "transparent", "currentcolor", "inherit"}


def is_grey(value: str) -> bool:
    v = value.strip().lower()
    if v in ALLOWED_WORDS or v.startswith("url(#"):
        return True
    m = GREY_HEX.fullmatch(v)
    if m:
        h = m.group(1)
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        return h[0:2] == h[2:4] == h[4:6]
    m2 = re.fullmatch(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(,\s*[\d.]+\s*)?\)", v)
    if m2:
        return m2.group(1) == m2.group(2) == m2.group(3)
    return v in {"gray", "grey"}


def colour_values(page: str) -> list[str]:
    """Every colour the page sets: fill, stroke and colour attributes, the same properties in
    style attributes and the stylesheet, and every hex or rgb() value in the style or SVG."""
    values: list[str] = []
    values += re.findall(r'\b(?:fill|stroke|stop-color|color|flood-color)="([^"]*)"', page)
    styled = " ".join(re.findall(r"<style>(.*?)</style>", page, re.S))
    styled += " " + " ".join(re.findall(r'style="([^"]*)"', page))
    styled += " " + " ".join(re.findall(r"<svg\b.*?</svg>", page, re.S))
    values += re.findall(
        r"\b(?:fill|stroke|color|background(?:-color)?|border(?:-\w+)?-color|stop-color)\s*:\s*"
        r"(#[0-9a-fA-F]+|url\(#[^)]*\)|rgba?\([^)]*\)|hsla?\([^)]*\)|[a-zA-Z]+)",
        styled,
    )
    values += [m.group(0) for m in GREY_HEX.finditer(styled)]
    values += re.findall(r"rgba?\([^)]*\)|hsla?\([^)]*\)", styled)
    return values


def test_only_black_white_and_grey(page: str) -> None:
    values = colour_values(page)
    assert len(values) > 50  # the scan found the colours of charts and stylesheet
    bad = sorted({v for v in values if not is_grey(v)})
    assert bad == [], bad


def test_the_colour_scan_catches_a_colour() -> None:
    """The scan is not vacuous: a red fill, a blue stroke and a coloured CSS value fail."""
    for sample in (
        '<svg><path style="fill: #1f77b4"/></svg>',
        '<svg><path stroke="#ff0000"/></svg>',
        "<style>p { color: rgb(10, 20, 30); }</style>",
        "<style>p { background: red; }</style>",
    ):
        assert any(not is_grey(v) for v in colour_values(sample)), sample


def test_no_external_urls_or_scripts(page: str) -> None:
    assert not re.search(r"https?://|ftp://", page)
    assert not re.search(r"<script|<link|@import|<iframe|<img", page, re.I)
    assert not re.search(r'\b(?:src|href|xlink:href)="(?!#)[^"]*"', page)


def test_sections_staleness_and_missing_files(page: str) -> None:
    for key in ("E1_storage", "E2_build", "E3_query", "E4_fetch", "E5_tradeoffs", "E6_freshness",
                "E7_location", "E8_ingest", "method", "appendix", "headline"):  # fmt: skip
        assert f'id="{key}"' in page
    # E5's files are missing: the section says so, and the page still builds
    e5 = page.split('id="E5_tradeoffs"')[1].split("</section>")[0]
    assert "Not found in the results folder: E5_tradeoffs.csv, E5_tradeoffs.json" in e5
    # Every run in the fixture is older than HEAD
    assert page.count("Ran on older code (commit 76b7a05); to be rerun.") >= 4
    assert "Ran on older code (commit 27dc70a); to be rerun." in page
    # Charts are inline SVG with captions naming their source CSV
    assert page.count("<figure><svg") >= 15
    for cap in re.findall(r"<figcaption>(.*?)</figcaption>", page, re.S):
        assert "Source:" in cap
    assert "results/probe_latency" in page  # the probe scatter
    assert "From RUN_NOTES.md" in page and "E2 overlapped a suspend." in page


def test_headlines_come_from_the_csvs(page: str) -> None:
    head = page.split('id="headline"')[1].split("</section>")[0]
    with open(FIXTURE / "E8_ingest.csv", newline="") as fh:
        envelope = next(r for r in csv.DictReader(fh) if r["op"] == "open_and_verify")
    assert f"{envelope['median_us']} µs (p95 {envelope['p95_us']} µs)" in head
    with open(FIXTURE / "E1_storage.csv", newline="") as fh:
        rows = list(csv.DictReader(fh))
    biggest = max(rows, key=lambda r: int(r["n"]))
    assert f"{biggest['i2_bytes_per_tuple']} B (local I1)" in head
    assert head.count("<tr>") >= 9


def test_attack_sections_and_charts(page: str) -> None:
    """The attack results, when present, get their sections and the §8 charts."""
    for name in ("A1", "A2", "A3", "A3_vehicles_per_index", "A6a", "A6b", "A6c"):
        assert f'id="attack_{name}"' in page
    for caption in ("A1: Kendall", "A2: mean absolute error", "A3: attacker advantage",
                    "A3: confident correct inferences", "A6a: mean absolute error"):  # fmt: skip
        assert caption in page
    assert "COLLUSION EXPERIMENT" in page
