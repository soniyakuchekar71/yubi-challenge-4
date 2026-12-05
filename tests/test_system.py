"""System-level invariants: determinism, order/worker independence, no leakage,
zero false positives on compliant traffic, drift detection, accuracy floor."""
import dataclasses
import random

from voiceaudit.metrics import evaluate
from voiceaudit.models import ALL_RULES, Call
from voiceaudit.monitor import detect_drift
from voiceaudit.pipeline import audit_calls
from voiceaudit.simulator import generate

N = 6000


def _key(audits):
    return [(a.call_id, a.rules) for a in sorted(audits, key=lambda a: a.call_id)]


def test_generator_deterministic_and_exact_count():
    a, ta = generate(1500, seed=3)
    b, tb = generate(1500, seed=3)
    assert a == b and ta == tb and len(a) == 1500
    assert generate(1500, seed=4)[0] != a


def test_call_objects_carry_no_ground_truth():
    names = {f.name for f in dataclasses.fields(Call)}
    assert names == {"call_id", "customer_id", "start_utc", "utc_offset_min", "turns"}


def test_audit_is_deterministic():
    calls, _ = generate(N, 11)
    assert audit_calls(calls, workers=1) == audit_calls(calls, workers=1)


def test_result_independent_of_input_order():
    calls, _ = generate(N, 11)
    shuffled = calls[:]; random.Random(1).shuffle(shuffled)
    assert _key(audit_calls(calls, workers=1)) == _key(audit_calls(shuffled, workers=1))


def test_result_independent_of_worker_count():
    calls, _ = generate(N, 11)
    assert _key(audit_calls(calls, workers=1)) == _key(audit_calls(calls, workers=2, chunksize=200))


def test_zero_false_positives_on_simulated_traffic():
    calls, truth = generate(N, 5)
    m = evaluate(audit_calls(calls, workers=1), truth, "all")["MICRO"]
    assert m["fp"] == 0 and m["precision"] == 1.0


def test_every_planted_nonholdout_violation_is_caught():
    calls, truth = generate(N, 5)
    for s in ("clean", "hard"):
        m = evaluate(audit_calls(calls, workers=1), truth, s)["MICRO"]
        assert m["fn"] == 0, s


def test_each_rule_is_exercised_by_the_simulator():
    calls, truth = generate(20000, 7)
    seen = set().union(*(g.rules for g in truth.values()))
    assert seen == set(ALL_RULES)


def test_evidence_redaction_invariant_at_scale():
    import re
    calls, _ = generate(N, 9)
    for a in audit_calls(calls, workers=1):
        for v in a.violations:
            assert not re.search(r"\d{6,}", re.sub(r"\D*REDACTED\D*", "", v.evidence)), v.evidence


def test_drift_alert_fires_only_during_incident():
    calls, _ = generate(20000, 7, incident=True)
    alerts = detect_drift(audit_calls(calls, workers=1))
    assert alerts and {a.rule for a in alerts} == {"THREAT"}
    assert min(a.window for a in alerts) >= 10   # incident begins at ~60% of the timeline


def test_no_drift_alert_without_incident():
    calls, _ = generate(20000, 7, incident=False)
    assert detect_drift(audit_calls(calls, workers=1)) == []


def test_throughput_far_exceeds_daily_requirement():
    import time
    calls, _ = generate(4000, 2)
    t0 = time.perf_counter(); audit_calls(calls, workers=1); dt = time.perf_counter() - t0
    assert 4000 / dt > 100_000 / 86400 * 50   # >=50x the average 100k-calls/day rate
