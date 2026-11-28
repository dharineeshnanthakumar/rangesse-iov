import json, sys, collections, pickle
from pathlib import Path
from rangesse.attacks import runner, publicdata, score
from rangesse.attacks.order import run_a1
from rangesse.attacks.prior import A1Prior
from rangesse.attacks.values import interval_estimates, workload_fit_reverse
from rangesse.attacks.views import load_cloud_view
SCR = Path(sys.argv[1])
meta = json.loads(Path("results/attacks/A3.json").read_text())
folder = Path("results/attacks/traces") / meta["traces"]["A3/1/main"]["key"] / "nk1_1"
calib = pickle.loads((SCR / "calib_main_1.pkl").read_bytes())
table = publicdata.quantile_table([v for v, _ in calib])
profile = publicdata.touch_profile("realistic_limits", 4001)
base = folder / "realistic_limits__live_only__nopast"
view = load_cloud_view(base / "adversary" / "cloud")
truth = score.load_ground_truth(base / "ground_truth")
a1 = run_a1(view, A1Prior(), (len(view.queries),), None)
speed = {r["rid"]: r["speed"] for r in truth.raw["records"]}
last = max(a1.checkpoints)
orders = a1.checkpoints[last]
print("indexes in truth", len(truth.raw["indexes"]), "ownership indexes", len(a1.ownership.owner), "orders", len(orders),
      "orders with hybrid", sum(1 for o in orders if o.hybrid))
stats = collections.Counter()
for o in orders:
    if not o.hybrid: continue
    n = len(o.hybrid)
    fw = interval_estimates(o.hybrid, o.hybrid_span, table)
    mir = {r: (n - 1 - hi, n - 1 - lo) for r, (lo, hi) in o.hybrid_span.items()}
    bw = interval_estimates(o.hybrid[::-1], mir, table)[::-1]
    rev = workload_fit_reverse(fw, bw, o.hybrid, o.touches, profile)
    sp = [speed.get(r) for r in o.hybrid if r in speed]
    s0, s1 = speed.get(o.hybrid[0]), speed.get(o.hybrid[-1])
    true_rev = (s0 or 0) > (s1 or 0)
    stats["rev==truth"] += rev == true_rev
    stats["n"] += 1
    stats["real records in order share"] += len(sp) / n
    mx = max(sp) if sp else None
    stats["max at an end"] += mx in (s0, s1)
print(dict(stats))
o = next(o for o in orders if o.hybrid and len(o.hybrid) > 20)
print("example order speeds:", [speed.get(r, 'dummy') for r in o.hybrid][:60])
print("touches sample", list(o.touches.items())[:5] if hasattr(o.touches, 'items') else type(o.touches))
