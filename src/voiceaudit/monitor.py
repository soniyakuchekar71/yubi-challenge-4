"""Continuous monitoring: per-rule violation-rate drift detection on a call stream."""
from __future__ import annotations

import math
from dataclasses import dataclass

from .models import (CallAudit, DISCLOSURE, IDENTITY, THIRD_PARTY, THREAT, FALSE_CLAIM, PII, DNC_IGNORED)

# Agent-behaviour rules: a rate shift here means the agent model/prompt regressed.
# Scheduler rules (hours, frequency, callback) have strong diurnal/cluster structure
# and are critical on ANY occurrence, so they are not rate-monitored.
MONITORED = (DISCLOSURE, IDENTITY, THIRD_PARTY, THREAT, FALSE_CLAIM, PII, DNC_IGNORED)


@dataclass(frozen=True)
class Alert:
    window: int
    rule: str
    rate: float
    baseline: float
    z: float
    count: int


def detect_drift(audits: list[CallAudit], window: int = 1000, baseline_windows: int = 2,
                 z_threshold: float = 5.0, min_count: int = 5, min_ratio: float = 3.0) -> list[Alert]:
    """Tumbling windows over time-ordered audits. Baseline = pooled first
    `baseline_windows` windows (Laplace-smoothed). Alert only if BOTH statistically
    significant (one-sided binomial z >= 5, stricter than 4 to absorb multiple testing across
    rules x windows) AND practically significant (rate >= 3x baseline). Deterministic; O(n)."""
    ordered = sorted(audits, key=lambda a: (a.start_utc, a.call_id))
    wins = [ordered[i:i + window] for i in range(0, len(ordered) - window + 1, window)]
    if len(wins) <= baseline_windows:
        return []
    base_n = sum(len(w) for w in wins[:baseline_windows])
    base = {r: (sum(1 for w in wins[:baseline_windows] for a in w if r in a.rules) + 1) / (base_n + 2) for r in MONITORED}
    alerts: list[Alert] = []
    for wi, w in enumerate(wins[baseline_windows:], start=baseline_windows):
        n = len(w)
        for r in MONITORED:
            k = sum(1 for a in w if r in a.rules)
            p = k / n
            p0 = base[r]
            z = (p - p0) / math.sqrt(p0 * (1 - p0) / n)
            if k >= min_count and z >= z_threshold and p >= min_ratio * p0:
                alerts.append(Alert(wi, r, round(p, 4), round(p0, 4), round(z, 2), k))
    return alerts
