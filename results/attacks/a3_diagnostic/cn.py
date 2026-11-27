import json, sys, collections, pickle
from pathlib import Path
from rangesse.attacks import runner, publicdata, score
from rangesse.attacks.order import run_a1
from rangesse.attacks.prior import A1Prior, A2Prior
from rangesse.attacks.vehicle import _Evidence
from rangesse.attacks.ownership import split_fetch
from rangesse.attacks.views import load_cloud_view
SCR = Path(sys.argv[1])
p = runner.FULL
meta = json.loads(Path("results/attacks/A3.json").read_text())
folder = Path("results/attacks/traces") / meta["traces"]["A3/1/main"]["key"] / "nk1_1"
calib = pickle.loads((SCR / "calib_main_1.pkl").read_bytes())
prior = A2Prior(speed_quantiles=publicdata.quantile_table([v for v, _ in calib]), prior_source="x",
                workload_shape="x", workload_touch_profile=publicdata.touch_profile("realistic_limits", 4001))
from rangesse.attacks.prior import A3Prior
for sname in ("realistic_limits__live_only", "realistic_limits__live_only__nopast"):
    base = folder / sname
    view = load_cloud_view(base / "adversary" / "cloud")
    truth = score.load_ground_truth(base / "ground_truth")
    a1 = run_a1(view, A1Prior(), (len(view.queries),), None)
    a3p = A3Prior(area="a", window_start_s=0, window_end_s=1, presence_s=1, report_interval_s=5, n_min=1, k_min=1,
                  speeding_kmh=50, road_speeding_rate=0.03, index_ids=None, speed_quantiles=prior.speed_quantiles,
                  workload_shape="x", workload_touch_profile=prior.workload_touch_profile, workload_thresholds=(50, 100, 110, 120))
    ev = _Evidence(view, a1, a3p)
    speed = {r["rid"]: r["speed"] for r in truth.raw["records"]}
    # is 'top' really the fastest record of its index?
    own = a1.ownership.owner
    right = sum(1 for i, t in ev.top.items() if speed.get(t) == max(speed.get(r, -1) for r in own[i]))
    tops_speed = collections.Counter(min(speed.get(t, -1) // 10 * 10, 150) for t in ev.top.values())
    nq = len(view.queries)
    spq = 0; empties = 0; searched = collections.Counter(); per_q_idx = []
    for q in view.queries:
        parts = split_fetch(q.fetched_rids, q.index_ids, a1.ownership)
        sp = any(ev.top.get(i) in s for i, s in parts.items())
        spq += sp
        per_q_idx.append(len(q.index_ids))
        if sp:
            empties += sum(1 for i in q.index_ids if i not in parts)
    tq = truth.raw["queries"]
    print(sname, "queries", nq, "orders", len(ev.top), "top is the max-speed record:", right,
          "top speeds", sorted(tops_speed.items()))
    print("   speeding queries", spq, "empty (index searched, nothing fetched) in them", empties,
          "indexes per query mean", sum(per_q_idx) / nq)
    print("   truth queries ranges", collections.Counter((q["lo"], q["hi"]) for q in tq).most_common(6),
          "t1 None share", sum(q["t1"] is None for q in tq) / len(tq), "t2 None share", sum(q["t2"] is None for q in tq) / len(tq))
    print("   truth: results==0 share", sum(q["results"] == 0 for q in tq) / len(tq))
