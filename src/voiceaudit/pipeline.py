"""Scalable audit pipeline: parallel stateless pass + deterministic stateful pass."""
from __future__ import annotations

import multiprocessing as mp
import os
import time
from typing import Iterable, Sequence

from .models import Call, CallAudit, Policy, DEFAULT_POLICY
from .rules import apply_stateful, audit_call

_POLICY: Policy = DEFAULT_POLICY


def _init_worker(policy: Policy) -> None:
    global _POLICY
    _POLICY = policy


def _audit_one(call: Call) -> CallAudit:
    return audit_call(call, _POLICY)


def audit_calls(calls: Sequence[Call], policy: Policy = DEFAULT_POLICY, workers: int | None = None,
                chunksize: int = 512) -> list[CallAudit]:
    """Audit every call. Output is identical for any worker count (pool.imap keeps
    order and the stateful pass sorts by (time, id))."""
    workers = workers or os.cpu_count() or 1
    if workers <= 1 or len(calls) < 2 * chunksize:
        stateless = [audit_call(c, policy) for c in calls]
    else:
        with mp.get_context("fork" if hasattr(os, "fork") else "spawn").Pool(workers, _init_worker, (policy,)) as pool:
            stateless = list(pool.imap(_audit_one, calls, chunksize=chunksize))
    return apply_stateful(stateless, policy)


def latency_profile(calls: Iterable[Call], policy: Policy = DEFAULT_POLICY, limit: int = 20000) -> dict:
    """Per-call single-thread latency percentiles (microseconds)."""
    samples: list[float] = []
    for i, c in enumerate(calls):
        if i >= limit:
            break
        t0 = time.perf_counter()
        audit_call(c, policy)
        samples.append((time.perf_counter() - t0) * 1e6)
    samples.sort()
    if not samples:
        return {}
    pick = lambda q: samples[min(len(samples) - 1, int(q * len(samples)))]
    return {"n": len(samples), "p50_us": round(pick(0.50), 1), "p95_us": round(pick(0.95), 1),
            "p99_us": round(pick(0.99), 1), "max_us": round(samples[-1], 1)}


def throughput(calls: Sequence[Call], policy: Policy = DEFAULT_POLICY, workers: int | None = None) -> dict:
    t0 = time.perf_counter()
    audits = audit_calls(calls, policy, workers)
    dt = time.perf_counter() - t0
    return {"calls": len(calls), "seconds": round(dt, 3), "calls_per_sec": round(len(calls) / dt, 1),
            "workers": workers or os.cpu_count() or 1, "violations": sum(len(a.violations) for a in audits)}
