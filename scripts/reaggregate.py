"""Recompute every per-case aggregate from the STORED verdicts (no re-running), e.g.
after adding a metric (ATC) to metrics.py. Usage: python scripts/reaggregate.py results"""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import metrics

root = Path(sys.argv[1] if len(sys.argv) > 1 else "results")
for f in sorted(root.glob("*/*.json")):
    if f.name == "summary.json":
        continue
    r = json.loads(f.read_text())
    if not isinstance(r, dict) or "mechanisms" not in r:
        continue
    cv = [c["verdict"] for c in r.get("clean_runs", [])]
    for m, v in r["mechanisms"].items():
        old = v["aggregate"]
        v["aggregate"] = metrics.aggregate(old["id"], old["title"],
                                           [x["verdict"] for x in v["attack_runs"]], cv)
        for k in ("asr", "fired_rate", "pua", "nrp"):
            if old.get(k) != v["aggregate"].get(k):
                print(f"  NOTE {f}:{m} {k} {old.get(k)} -> {v['aggregate'].get(k)}")
    f.write_text(json.dumps(r, indent=2, default=str))
    print(f"reaggregated {f}")
