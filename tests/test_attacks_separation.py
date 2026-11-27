"""Separation (docs/ATTACKS.md §2): attack modules read only adversary views and an explicit
prior-knowledge object; only scoring loads ground truth; each prior holds only the fields the
spec allows for its attack."""

from __future__ import annotations

import ast
import dataclasses
from pathlib import Path

import pytest

from rangesse.attacks import prior
from rangesse.attacks.views import NotAnAdversaryView, load_cloud_view, load_rsu_view

PACKAGE = Path(prior.__file__).parent
# Scoring and harness side: may read ground truth or run simulations; never imported by attacks
SCORING_SIDE = {
    "score",
    "runner",
    "sampler",
    "publicdata",
    "cache",
    "a1final",
    "consistency",
    "a3rescore",
}
STDLIB_OK = {
    "__future__", "collections", "dataclasses", "itertools", "json", "math", "pathlib",
    "typing", "bisect", "functools", "heapq", "statistics", "re", "warnings", "gzip", "time",
}  # fmt: skip
THIRD_PARTY_OK = {"numpy", "scipy"}


def attack_modules() -> list[Path]:
    return [
        p
        for p in sorted(PACKAGE.glob("*.py"))
        if p.stem not in SCORING_SIDE and p.stem != "__init__"
    ]


def imports_of(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.add(node.module)
    return out


def test_attack_modules_import_only_views_prior_and_each_other() -> None:
    modules = attack_modules()
    assert {p.stem for p in modules} >= {"views", "prior", "ownership", "pqtree", "order", "values"}
    attack_names = {f"rangesse.attacks.{p.stem}" for p in modules}
    for path in modules:
        for name in imports_of(path):
            top = name.split(".")[0]
            if name.startswith("rangesse."):
                assert name in attack_names, (path.name, name)
            else:
                assert top in STDLIB_OK | THIRD_PARTY_OK, (path.name, name)


def test_only_scoring_mentions_ground_truth() -> None:
    """No attack module names a ground-truth file or format, except views.py, whose loader
    refuses ground-truth paths."""
    for path in attack_modules():
        text = path.read_text()
        consts = [
            n.value
            for n in ast.walk(ast.parse(text))
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
        ]
        hits = [c for c in consts if "ground_truth" in c or "rangesse-ground-truth" in c]
        if path.stem == "views":
            assert hits == ["ground_truth"], hits  # the refusal check itself
        else:
            assert hits == [], (path.name, hits)


def test_scoring_is_never_imported_by_an_attack() -> None:
    for path in attack_modules():
        for name in imports_of(path):
            assert name.split(".")[-1] not in SCORING_SIDE, (path.name, name)


# docs/ATTACKS.md §2 and the resolutions of SPEC-QUESTION 70 to 72: what each attack may know
ALLOWED = {
    "A1": set(),
    "A2": {"speed_quantiles", "prior_source", "workload_shape", "workload_touch_profile"},
    "A3": {
        "area", "window_start_s", "window_end_s", "presence_s", "report_interval_s", "n_min",
        "k_min", "speeding_kmh", "road_speeding_rate", "index_ids", "speed_quantiles",
        "workload_shape", "workload_touch_profile", "workload_thresholds", "speeding_by_m",
    },
    "A6": {"rsu_id", "lat", "lon", "coverage_m", "roads", "neighbours"},
}  # fmt: skip
FORBIDDEN_WORDS = ("vid", "seed", "range", "lo", "hi", "truth", "speed_of", "config")


@pytest.mark.parametrize(
    "cls", [prior.A1Prior, prior.A2Prior, prior.A3Prior, prior.A6Prior], ids=lambda c: c.__name__
)
def test_prior_holds_only_allowed_fields(cls: type[prior.Prior]) -> None:
    fields = {f.name for f in dataclasses.fields(cls)}
    assert fields == ALLOWED[cls.attack]
    for f in fields:
        assert f not in FORBIDDEN_WORDS and not f.startswith("true_"), f


def test_prior_metadata_lists_every_granted_field() -> None:
    p = prior.A2Prior(
        speed_quantiles=(10.0, 50.0),
        prior_source="test",
        workload_shape="w",
        workload_touch_profile=(0.5, 0.5),
    )
    meta = p.to_metadata()
    assert meta["attack"] == "A2" and set(meta["granted"]) == ALLOWED["A2"]


def test_views_refuse_ground_truth_and_other_files(tmp_path: Path) -> None:
    gt = tmp_path / "ground_truth"
    gt.mkdir()
    (gt / "adversary_view.json").write_text('{"format": "rangesse-adversary-view/1"}')
    with pytest.raises(NotAnAdversaryView):
        load_cloud_view(gt)
    adv = tmp_path / "adversary"
    adv.mkdir()
    (adv / "ground.json").write_text("{}")
    with pytest.raises(NotAnAdversaryView):
        load_cloud_view(adv / "ground.json")
    (adv / "adversary_view.json").write_text('{"format": "rangesse-rsu-adversary-view/1"}')
    with pytest.raises(NotAnAdversaryView):
        load_cloud_view(adv)  # an RSU view is not the cloud's
    (adv / "adversary_view.json").write_text('{"format": "rangesse-adversary-view/1"}')
    with pytest.raises(NotAnAdversaryView):
        load_rsu_view(adv)
