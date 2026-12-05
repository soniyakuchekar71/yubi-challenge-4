"""Precision / recall of the auditor against simulator ground truth."""
from __future__ import annotations

from .models import ALL_RULES, CallAudit
from .simulator import GroundTruth


def _prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4)}


def evaluate(audits: list[CallAudit], truth: dict[str, GroundTruth], subset: str = "all") -> dict:
    """subset: all | clean (no hard/holdout planted) | hard (hard, no holdout) | holdout (any unseen paraphrase)"""
    def keep(g: GroundTruth) -> bool:
        return {"all": True, "clean": not g.hard and not g.holdout, "hard": g.hard and not g.holdout, "holdout": g.holdout}[subset]

    per_rule = {r: [0, 0, 0] for r in ALL_RULES}
    for a in audits:
        g = truth[a.call_id]
        if not keep(g):
            continue
        for r in ALL_RULES:
            pred, act = r in a.rules, r in g.rules
            if pred and act:
                per_rule[r][0] += 1
            elif pred:
                per_rule[r][1] += 1
            elif act:
                per_rule[r][2] += 1
    out = {r: _prf(*v) for r, v in per_rule.items()}
    tp, fp, fn = (sum(v[i] for v in per_rule.values()) for i in range(3))
    out["MICRO"] = _prf(tp, fp, fn)
    return out
