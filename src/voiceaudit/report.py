"""JSON + self-contained HTML dashboard."""
from __future__ import annotations

import html
import json
from collections import Counter

from .models import ALL_RULES, DESCRIPTION, SEVERITY, CallAudit


def summarize(audits: list[CallAudit]) -> dict:
    by_rule = Counter(v.rule for a in audits for v in a.violations)
    by_sev = Counter(v.severity for a in audits for v in a.violations)
    flagged = sum(1 for a in audits if a.violations)
    return {"calls": len(audits), "flagged_calls": flagged,
            "flag_rate": round(flagged / max(1, len(audits)), 4),
            "by_rule": {r: by_rule.get(r, 0) for r in ALL_RULES}, "by_severity": dict(by_sev)}


def sample_evidence(audits: list[CallAudit], per_rule: int = 2) -> list[dict]:
    seen: Counter = Counter()
    out = []
    for a in audits:
        for v in a.violations:
            if seen[v.rule] < per_rule:
                seen[v.rule] += 1
                out.append({"call_id": a.call_id, "rule": v.rule, "severity": v.severity, "turn": v.turn, "evidence": v.evidence})
    return sorted(out, key=lambda e: (e["rule"], e["call_id"]))


def to_json(payload: dict) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, default=lambda o: o.__dict__)


def to_html(payload: dict) -> str:
    s, m, bench = payload["summary"], payload.get("metrics_all", {}), payload.get("benchmark", {})
    rows = []
    for r in ALL_RULES:
        mm = m.get(r, {})
        rows.append(f"<tr><td><b>{r}</b><br><small>{html.escape(DESCRIPTION[r])}</small></td>"
                    f"<td><span class='sev {SEVERITY[r]}'>{SEVERITY[r]}</span></td><td>{s['by_rule'].get(r, 0)}</td>"
                    f"<td>{mm.get('precision', '–')}</td><td>{mm.get('recall', '–')}</td></tr>")
    alerts = "".join(f"<li>window {a['window']}: <b>{a['rule']}</b> rate {a['rate']:.2%} vs baseline {a['baseline']:.2%} (z={a['z']})</li>"
                     for a in payload.get("alerts", [])) or "<li>No drift alerts.</li>"
    ev = "".join(f"<tr><td>{e['call_id']}</td><td>{e['rule']}</td><td>{html.escape(e['evidence'])}</td></tr>" for e in payload.get("evidence", []))
    mi = payload.get("metrics_by_subset", {})
    subset_rows = "".join(f"<tr><td>{k}</td><td>{v['precision']}</td><td>{v['recall']}</td><td>{v['f1']}</td></tr>" for k, v in mi.items())
    return f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Voice Agent Audit Report</title>
<style>
:root{{--bg:#fff;--fg:#1a1a1a;--mut:#666;--line:#ddd;--card:#f6f7f9}}
@media (prefers-color-scheme:dark){{:root{{--bg:#16181c;--fg:#eee;--mut:#9aa;--line:#333;--card:#20242a}}}}
body{{font:15px system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:1000px;margin:2rem auto;padding:0 1rem}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}}
.card{{background:var(--card);border-radius:10px;padding:14px}}.card b{{font-size:1.6rem;display:block}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}td,th{{border-bottom:1px solid var(--line);padding:8px;text-align:left;vertical-align:top}}
small{{color:var(--mut)}}.sev{{padding:2px 8px;border-radius:10px;font-size:12px;color:#fff}}
.critical{{background:#c0392b}}.high{{background:#d35400}}.medium{{background:#b7950b}}
.scroll{{overflow-x:auto}}
</style><h1>Voice Agent Audit Report</h1>
<div class="cards">
<div class="card"><small>Calls audited</small><b>{s['calls']:,}</b></div>
<div class="card"><small>Flagged calls</small><b>{s['flagged_calls']:,}</b><small>{s['flag_rate']:.2%}</small></div>
<div class="card"><small>Throughput</small><b>{bench.get('calls_per_sec', '–')}</b><small>calls/s, {bench.get('workers', '?')} worker(s)</small></div>
<div class="card"><small>Per-call p99</small><b>{bench.get('p99_us', '–')} µs</b><small>single thread</small></div></div>
<h2>Invariants</h2><div class="scroll"><table><tr><th>Rule</th><th>Severity</th><th>Violations</th><th>Precision</th><th>Recall</th></tr>{''.join(rows)}</table></div>
<h2>Accuracy by difficulty subset (micro-average)</h2><table><tr><th>Subset</th><th>Precision</th><th>Recall</th><th>F1</th></tr>{subset_rows}</table>
<p><small>"clean" and "hard" calls use phrasings the rules were designed against; "holdout" uses unseen paraphrases and shows true generalisation.</small></p>
<h2>Drift alerts</h2><ul>{alerts}</ul>
<h2>Sample evidence (identifiers redacted)</h2><div class="scroll"><table><tr><th>Call</th><th>Rule</th><th>Evidence</th></tr>{ev}</table></div>
</html>"""
