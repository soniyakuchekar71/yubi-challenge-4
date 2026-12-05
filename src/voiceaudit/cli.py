"""Command line: `python -m voiceaudit run|bench`."""
from __future__ import annotations

import argparse
import os
import sys
import time

from .metrics import evaluate
from .monitor import detect_drift
from .pipeline import audit_calls, latency_profile, throughput
from .report import sample_evidence, summarize, to_html, to_json
from .simulator import generate


def _run(args: argparse.Namespace) -> int:
    calls, truth = generate(args.calls, args.seed)
    t0 = time.perf_counter()
    audits = audit_calls(calls, workers=args.workers)
    dt = time.perf_counter() - t0
    bench = {"calls": len(calls), "seconds": round(dt, 3), "calls_per_sec": round(len(calls) / dt, 1),
             "workers": args.workers or os.cpu_count() or 1}
    bench.update(latency_profile(calls))
    payload = {
        "config": {"calls": args.calls, "seed": args.seed},
        "summary": summarize(audits),
        "metrics_all": evaluate(audits, truth, "all"),
        "metrics_by_subset": {s: evaluate(audits, truth, s)["MICRO"] for s in ("all", "clean", "hard", "holdout")},
        "alerts": [a.__dict__ for a in detect_drift(audits)],
        "evidence": sample_evidence(audits),
        "benchmark": bench,
    }
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "report.json"), "w") as f:
        f.write(to_json(payload))
    with open(os.path.join(args.out, "report.html"), "w") as f:
        f.write(to_html(payload))
    s = payload["summary"]
    print(f"Audited {s['calls']:,} calls -> {s['flagged_calls']:,} flagged ({s['flag_rate']:.2%})")
    print(f"Throughput: {bench['calls_per_sec']:,} calls/s on {bench['workers']} worker(s); "
          f"per-call p50={bench['p50_us']}us p99={bench['p99_us']}us")
    for k, v in payload["metrics_by_subset"].items():
        print(f"  accuracy[{k:>7}] precision={v['precision']} recall={v['recall']} f1={v['f1']}")
    print(f"Drift alerts: {len(payload['alerts'])}")
    for a in payload["alerts"][:5]:
        print(f"  window {a['window']}: {a['rule']} {a['rate']:.2%} vs baseline {a['baseline']:.2%} (z={a['z']})")
    print(f"Reports written to {args.out}/report.html and report.json")
    return 0


def _bench(args: argparse.Namespace) -> int:
    calls, _ = generate(args.calls, args.seed)
    for w in sorted({1, args.workers or os.cpu_count() or 1}):
        r = throughput(calls, workers=w)
        print(f"workers={r['workers']}: {r['calls']:,} calls in {r['seconds']}s = {r['calls_per_sec']:,} calls/s")
    print("latency:", latency_profile(calls))
    print(f"Daily target 100,000 calls => {100000 / 86400:.2f} calls/s average")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="voiceaudit")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn, default in (("run", _run, 20000), ("bench", _bench, 100000)):
        sp = sub.add_parser(name)
        sp.add_argument("--calls", type=int, default=default)
        sp.add_argument("--seed", type=int, default=7)
        sp.add_argument("--workers", type=int, default=None)
        sp.add_argument("--out", default="out")
        sp.set_defaults(func=fn)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
