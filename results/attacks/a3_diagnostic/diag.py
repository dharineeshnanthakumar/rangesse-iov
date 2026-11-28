"""A3 diagnostic on cached traces: confusion matrices, baseline, confident negatives."""
import json, pickle, sys, collections
from pathlib import Path
from rangesse.attacks import runner, publicdata, sampler, score
from rangesse.attacks.order import run_a1
from rangesse.attacks.prior import A1Prior, A2Prior
from rangesse.attacks.vehicle import run_a3
from rangesse.attacks.views import load_cloud_view
from rangesse.eval.trace_export import LIMIT_THRESHOLDS, variant_label
from rangesse.config import Config
from rangesse.sim.simulation import SimSettings

area, seed, n_min, k_min = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
streams_wanted = sys.argv[5].split(",")
SCR = Path(sys.argv[6])
p = runner.FULL
meta = json.loads(Path("results/attacks/A3.json").read_text())
folder = Path("results/attacks/traces") / meta["traces"][f"A3/{seed}/{area}"]["key"]
g, veh, sec, delta = p.a3_main if area == "main" else p.a3_sparse
settings = SimSettings(rows=g, cols=g, vehicles=veh, seed=seed)
cal_file = SCR / f"calib_{area}_{seed}.pkl"
if cal_file.exists():
    calib = pickle.loads(cal_file.read_bytes())
else:
    calib = publicdata.simulated_reports(settings, p.prior_seconds, seed + 3000, SCR / "work")
    cal_file.write_bytes(pickle.dumps(calib))
rates = publicdata.road_speeding_rates(calib)
assert rates == meta["a3_rates"][f"{seed}/{area}"], (rates, meta["a3_rates"][f"{seed}/{area}"])
cfg = Config(n_min=n_min, k_min=k_min, delta_s=delta, b_max=max(Config().b_max, n_min))
vfolder = folder / variant_label(cfg)
out = {}
for sname in streams_wanted:
    wl = "realistic_limits"
    prior = A2Prior(speed_quantiles=publicdata.quantile_table([v for v, _ in calib]),
                    prior_source=f"matched: independent simulation, seed {seed + 3000}",
                    workload_shape=f"{publicdata.WORKLOAD_SHAPE}; workload {wl}",
                    workload_touch_profile=publicdata.touch_profile(wl, seed + 4000))
    base = vfolder / sname
    view = load_cloud_view(base / "adversary" / "cloud")
    truth = score.load_ground_truth(base / "ground_truth")
    a1 = run_a1(view, A1Prior(), (len(view.queries),), p.a1_time_cap_s)
    at = view.queries[-1].time
    targets, bal = sampler.sample_targets(truth, p.a3_targets, seed + 5, prior,
        settings.report_interval_s, n_min, k_min, at, rates, LIMIT_THRESHOLDS, definition="limit")
    dec = run_a3(view, a1, sampler.attack_inputs(targets))
    rows = score.score_a3(dec, [t.speeding for t in targets], [t.area_class for t in targets])
    out[sname] = dict(targets=targets, dec=dec, rows=rows, bal=bal)
    print("==", sname, {k: round(v, 3) for k, v in rows[0].items() if isinstance(v, float)})
    cm = collections.Counter((t.speeding, d.guess) for t, d in zip(targets, dec))
    bm = collections.Counter((t.speeding, d.baseline_probability > 0.5) for t, d in zip(targets, dec))
    print("  attack   confusion (truth, guess):", dict(cm))
    print("  baseline confusion (truth, guess):", dict(bm))
    # breakdown by road limit and m
    by = collections.defaultdict(lambda: collections.Counter())
    for t, d in zip(targets, dec):
        by[(t.prior.speeding_kmh, d.m >= 23)][(t.speeding, d.baseline_probability > 0.5)] += 1
    for k in sorted(by): print("  limit, m>=23:", k, dict(by[k]))
    cn = [(t, d) for t, d in zip(targets, dec) if d.confident_negative]
    print("  confident negatives:", len(cn), "wrong:", sum(t.speeding for t, _ in cn))
pickle.dump({k: {"targets": v["targets"], "dec": v["dec"]} for k, v in out.items()},
            open(SCR / f"diag_{area}_{seed}_{n_min}_{k_min}.pkl", "wb"))
