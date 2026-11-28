"""Ablations: which A3 step loses the signal. Oracle top / oracle c, scoring-side knowledge."""
import json, pickle, sys, collections
from pathlib import Path
import numpy as np
from rangesse.attacks import runner, publicdata, sampler, score, vehicle
from rangesse.attacks.order import run_a1
from rangesse.attacks.prior import A1Prior, A2Prior
from rangesse.attacks.ownership import split_fetch
from rangesse.attacks.views import load_cloud_view
from rangesse.eval.trace_export import LIMIT_THRESHOLDS, variant_label
from rangesse.config import Config
from rangesse.sim.simulation import SimSettings

area, nk, sname, SCR, seed = sys.argv[1], tuple(map(int, sys.argv[2].split(","))), sys.argv[3], Path(sys.argv[4]), int(sys.argv[5])
p = runner.FULL
meta = json.loads(Path("results/attacks/A3.json").read_text())
g, veh, sec, delta = p.a3_main if area == "main" else p.a3_sparse
settings = SimSettings(rows=g, cols=g, vehicles=veh, seed=seed)
calib = pickle.loads((SCR / f"calib_{area}_{seed}.pkl").read_bytes())
rates = publicdata.road_speeding_rates(calib)
cfg = Config(n_min=nk[0], k_min=nk[1], delta_s=delta, b_max=max(Config().b_max, nk[0]))
base = Path("results/attacks/traces") / meta["traces"][f"A3/{seed}/{area}"]["key"] / variant_label(cfg) / sname
wl = "realistic_limits"
prior = A2Prior(speed_quantiles=publicdata.quantile_table([v for v, _ in calib]), prior_source="m",
                workload_shape=f"{publicdata.WORKLOAD_SHAPE}; workload {wl}",
                workload_touch_profile=publicdata.touch_profile(wl, seed + 4000))
view = load_cloud_view(base / "adversary" / "cloud")
truth = score.load_ground_truth(base / "ground_truth")
a1 = run_a1(view, A1Prior(), (len(view.queries),), p.a1_time_cap_s)
at = view.queries[-1].time
targets, _ = sampler.sample_targets(truth, p.a3_targets, seed + 5, prior, settings.report_interval_s,
                                    nk[0], nk[1], at, rates, LIMIT_THRESHOLDS, definition="limit")
pri = sampler.attack_inputs(targets)
y = [t.speeding for t in targets]
speed = {r["rid"]: r["speed"] for r in truth.raw["records"]}
own = a1.ownership
zero_resp = sum(1 for q in view.queries for s in q.searches if s.response_count == 0)
no_fetch = sum(1 for q in view.queries for i in q.index_ids if i not in split_fetch(q.fetched_rids, q.index_ids, own))
print(sname, "searches", sum(len(q.searches) for q in view.queries), "with response_count 0:", zero_resp,
      "searched index with nothing fetched:", no_fetch)
print("ownership: indexes", len(own.owner), "A1 orders at last checkpoint", len(a1.checkpoints[max(a1.checkpoints)]),
      "target indexes known to A3", np.mean([sum(i in own.owner for i in t.index_ids) / len(t.index_ids) for t in pri]))

def evaluate(label, ev):
    out = []
    for pp in pri:
        m = max(1, round(pp.presence_s / pp.report_interval_s))
        known = [i for i in pp.index_ids if i in ev.size]
        conf = any(ev.empty.get(i, 0) > 0 for i in known)
        n = sum(ev.size[i] for i in known)
        c = sum(ev.c_of(i, pp.speeding_kmh, pp.workload_thresholds) for i in known)
        out.append((0.0 if conf else vehicle.hypergeometric_any(n, c, m) if known else 1 - (1 - pp.road_speeding_rate) ** m, conf, c))
    acc = np.mean([(o[0] > 0.5) == t for o, t in zip(out, y)])
    cn = [t for o, t in zip(out, y) if o[1]]
    print(f"  {label:34s} acc {acc:.3f} auc {score.auc([o[0] for o in out], y):.3f} confident negatives {len(cn)} wrong {sum(cn)} mean c {np.mean([o[2] for o in out]):.2f}")
    return out

ev = vehicle._Evidence(view, a1, pri[0])
evaluate("pipeline", ev)
# A: oracle top = the truly fastest record of each index (owner sets)
class Oracle(vehicle._Evidence):
    def __init__(self, top_from):
        self.__dict__.update(ev.__dict__)
        self.top = top_from
        self.sets, self.empty = {}, {}
        for q in view.queries:
            parts = split_fetch(q.fetched_rids, q.index_ids, own)
            for i, s in parts.items():
                self.sets.setdefault(i, []).append(s)
            if any(self.top.get(i) in s for i, s in parts.items()):
                for i in q.index_ids:
                    if i not in parts:
                        self.empty[i] = self.empty.get(i, 0) + 1
top_all = {i: max(rids, key=lambda r: speed.get(r, -1)) for i, rids in own.owner.items() if rids}
evaluate("oracle top, all owned indexes", Oracle(top_all))
top_ordered = {i: t for i, t in top_all.items() if i in ev.top}
evaluate("oracle top, indexes A1 ordered", Oracle(top_ordered))
# B: oracle c: true count over V's limit in the given indexes
class OracleC(vehicle._Evidence):
    def __init__(self):
        self.__dict__.update(ev.__dict__)
    def c_of(self, i, limit, thresholds):
        return sum(1 for r in own.owner.get(i, ()) if speed.get(r, -1) > limit)
oc = OracleC(); oc.empty = {}
evaluate("oracle c (no confident negatives)", oc)
# What do target indexes look like? n vs V's m
ns = [sum(ev.size.get(i, 0) for i in pp.index_ids) for pp in pri]
ms = [max(1, round(pp.presence_s / pp.report_interval_s)) for pp in pri]
print("  n (records in given indexes) median", np.median(ns), " m median", np.median(ms))

# C: the indexes that held the area's records for W at any time up to the decision (not only
# those alive at the end), with oracle top / oracle c for indexes A1 has no order for
import dataclasses
hist_idx = [(i["index_id"], i["region_id"], set(i["rids"]), i["first_seen"]) for i in truth.raw["indexes"] if i["first_seen"] <= at]
recs = {r["rid"]: r for r in truth.raw["records"]}
pri_h = []
for t, pp in zip(targets, pri):
    area_rids = {r["rid"] for r in truth.raw["records"] if r.get("region_id") == t.region and r.get("cause") == "insert"
                 and pp.window_start_s <= r["ts"] / 1000 <= pp.window_end_s}
    ids = tuple(sorted(i for i, reg, rids, _ in hist_idx if reg == t.region and rids & area_rids))
    pri_h.append(dataclasses.replace(pp, index_ids=ids))
print("  given indexes per target: at the end", np.mean([len(p.index_ids) for p in pri]), "ever", np.mean([len(p.index_ids) for p in pri_h]))
pri_save = pri
pri = pri_h
o = Oracle(top_all); evaluate("ever-held indexes, oracle top", o)
class Mn(vehicle._Evidence):  # level-0 only: smallest indexes holding the area's W records
    pass
oc2 = OracleC(); oc2.empty = {}; evaluate("ever-held indexes, oracle c", oc2)
evaluate("ever-held indexes, pipeline top", ev)
