"""Upper-bound A3 attackers vs the pipeline, on cached traces (scoring-side knowledge)."""
import json, pickle, sys, collections
from pathlib import Path
import numpy as np
from rangesse.attacks import runner, publicdata, sampler, score
from rangesse.attacks.order import run_a1
from rangesse.attacks.prior import A1Prior, A2Prior
from rangesse.attacks.vehicle import run_a3
from rangesse.attacks.views import load_cloud_view
from rangesse.eval.trace_export import LIMIT_THRESHOLDS, variant_label
from rangesse.config import Config
from rangesse.sim.simulation import SimSettings

area, nk, streams, SCR = sys.argv[1], tuple(map(int, sys.argv[2].split(","))), sys.argv[3].split(","), Path(sys.argv[4])
seeds = [int(s) for s in sys.argv[5].split(",")]
p = runner.FULL
meta = json.loads(Path("results/attacks/A3.json").read_text())
g, veh, sec, delta = p.a3_main if area == "main" else p.a3_sparse
LIM = sampler.LIMITS
res = collections.defaultdict(list)
for seed in seeds:
    settings = SimSettings(rows=g, cols=g, vehicles=veh, seed=seed)
    cal_file = SCR / f"calib_{area}_{seed}.pkl"
    if cal_file.exists():
        calib = pickle.loads(cal_file.read_bytes())
    else:
        calib = publicdata.simulated_reports(settings, p.prior_seconds, seed + 3000, SCR / "work")
        cal_file.write_bytes(pickle.dumps(calib))
    rates = publicdata.road_speeding_rates(calib)
    assert rates == meta["a3_rates"][f"{seed}/{area}"]
    hist = {}
    for road in ("urban", "highway"):
        h = np.bincount([min(s, 255) for s, r in calib if r == road], minlength=256).astype(float) + 1e-3
        hist[road] = h / h.sum()
    cfg = Config(n_min=nk[0], k_min=nk[1], delta_s=delta, b_max=max(Config().b_max, nk[0]))
    folder = Path("results/attacks/traces") / meta["traces"][f"A3/{seed}/{area}"]["key"] / variant_label(cfg)
    for sname in streams:
        wl = "realistic_limits"
        prior = A2Prior(speed_quantiles=publicdata.quantile_table([v for v, _ in calib]),
                        prior_source=f"matched: independent simulation, seed {seed + 3000}",
                        workload_shape=f"{publicdata.WORKLOAD_SHAPE}; workload {wl}",
                        workload_touch_profile=publicdata.touch_profile(wl, seed + 4000))
        base = folder / sname
        view = load_cloud_view(base / "adversary" / "cloud")
        truth = score.load_ground_truth(base / "ground_truth")
        a1 = run_a1(view, A1Prior(), (len(view.queries),), p.a1_time_cap_s)
        at = view.queries[-1].time
        targets, _ = sampler.sample_targets(truth, p.a3_targets, seed + 5, prior, settings.report_interval_s,
                                            nk[0], nk[1], at, rates, LIMIT_THRESHOLDS, definition="limit")
        dec = run_a3(view, a1, sampler.attack_inputs(targets))
        # exact evidence per record
        road_of = {(r["vid"], r["seq"]): r["road"] for r in truth.raw["reports"]}
        rec = {r["rid"]: r for r in truth.raw["records"]}
        idx_rids = {i["index_id"]: set(i["rids"]) for i in truth.raw["indexes"]}
        tq = {q["adversary_query"]: q for q in truth.raw["queries"] if q["adversary_query"] is not None}
        feas = collections.defaultdict(lambda: np.ones(256, bool))
        live_only = "live_only" in sname
        for k, q in enumerate(view.queries):
            t = tq[k]; lo, hi = t["lo"], min(t["hi"], 255)
            rng = np.zeros(256, bool); rng[lo:hi + 1] = True
            fetched = set(q.fetched_rids)
            for i in q.index_ids:
                for r in idx_rids.get(i, ()):
                    if r in fetched:
                        feas[r] &= rng
                    else:
                        x = rec.get(r)
                        if x is None:
                            continue
                        live = x["valid_from"] <= q.time and (x["valid_to"] is None or q.time < x["valid_to"])
                        ts = x["ts"]
                        in_t = (t["t1"] is None or ts >= t["t1"]) and (t["t2"] is None or ts <= t["t2"])
                        if live and in_t and live_only:
                            feas[r] &= ~rng
        def p_over(r, limit, road):
            f = feas[r] if r in feas else np.ones(256, bool)
            h = hist[road] * f
            if h.sum() == 0:
                return 0.5
            return h[limit + 1:].sum() / h.sum()
        ubr, ubi, y = [], [], []
        for tgt, d in zip(targets, dec):
            w0, w1 = tgt.prior.window_start_s, tgt.prior.window_end_s
            mine = [r for r in truth.raw["records"] if r.get("vid") == tgt.vid and r["region_id"] == tgt.region
                    and r.get("cause") == "insert" and w0 <= r["ts"] / 1000 <= w1]
            q_r = 1.0
            for r in mine:
                road = road_of.get((r["vid"], r["seq"]), "urban")
                q_r *= 1 - p_over(r["rid"], LIM[road], road)
            ubr.append(1 - q_r)
            my_idx = {i for i, s in idx_rids.items() if any(r["rid"] in s for r in mine)}
            pool = {r for i in my_idx for r in idx_rids[i] if r in rec and w0 <= rec[r]["ts"] / 1000 <= w1}
            road0 = "urban" if tgt.prior.speeding_kmh == 50 else "highway"
            q_i = 1.0
            for r in pool:
                q_i *= 1 - p_over(r, tgt.prior.speeding_kmh, road0)
            ubi.append(1 - q_i)
            y.append(tgt.speeding)
        def acc(ps): return np.mean([(pp > 0.5) == yy for pp, yy in zip(ps, y)])
        def auc(ps): return score.auc(list(ps), y)
        row = dict(seed=seed, stream=sname, n=len(y), share=np.mean(y),
                   pipeline=acc([d.probability for d in dec]), pipeline_auc=auc([d.probability for d in dec]),
                   baseline=acc([d.baseline_probability for d in dec]),
                   ub_index=acc(ubi), ub_index_auc=auc(ubi), ub_record=acc(ubr), ub_record_auc=auc(ubr))
        res[sname].append(row)
        print({k: (round(v, 3) if isinstance(v, float) else v) for k, v in row.items()}, flush=True)
for s, rows in res.items():
    print("MEAN", s, {k: round(float(np.mean([r[k] for r in rows])), 3) for k in rows[0] if k not in ("seed", "stream")})
