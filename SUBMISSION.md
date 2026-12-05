# Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Soniya Dattatray Kuchekar
**Institution & Roll Identifier:** Vellore Institute of Technology, Bhopal | 23BHI10033
**GitHub Repository Link:** <https://github.com/soniyakuchekar71/yubi-challenge-4>
**Target Commit Hash:** b81a6daed895b15cdc3f220ea678a1eaf90873c7

## 1. Problem Definition
Autonomous voice agents make ~100,000 collection/reminder calls a day; humans cannot review them. I built the *auditor*, not the agent: a system that checks every call against 10 precise, machine-checkable policy invariants (calling hours, disclosures, identity verification, third-party privacy, threats, false claims, PII, do-not-call, call frequency), reports evidence with severity, and monitors for regressions.

## 2. Solution Approach with Use Case
1. Compliance officer runs `make run`; calls (synthetic, since no real data) flow through the audit pipeline.
2. Each call yields pass/fail per invariant with a redacted evidence snippet and severity.
3. Cross-call rules (callback after opt-out, daily frequency) run in a second pass.
4. A dashboard shows violations, precision/recall and drift alerts.

Trade-offs: deterministic rules over an LLM (speed, auditability, offline reproducibility vs. paraphrase recall); precision-first matching with negation handling, because false accusations erode trust in the auditor.

## 3. User Interface
CLI summary plus a self-contained, dark-mode-aware HTML dashboard (`out/report.html`) and `report.json`.

## 4. System Architecture & Technical Approach
Each invariant is a predicate over a call: C(call) → violations. Stateless predicates run in parallel; stateful ones fold over calls sorted by (time, id) with a per-customer ledger, so results are a pure function of the call *set*.
- **Normalisation:** accents, leetspeak (`arr3st`), spaced/dotted letters, stretched letters, and edit-distance-1 snapping onto a threat lexicon (with a benign allowlist: *policy*≠*police*).
- **Chunk merging:** consecutive same-speaker turns are merged so threats split across turns are seen.
- **Negation:** windowed, voided by conditional pivots (`do not pay, we will…`).
- **Timezones:** hours checked in customer-local time via UTC offset, including call *end*.
- **Drift:** tumbling 1,000-call windows; alert if one-sided binomial z ≥ 5 and rate ≥ 3× baseline.
Pure standard library: no dependency risk, trivially reproducible.

## 5. Invariants, Concurrency & Edge Conditions
Guaranteed and tested: determinism; identical output for any input order and worker count; zero ground-truth leakage (`Call` carries no labels); redaction of identifiers in evidence; no crash on empty, huge or Unicode-garbage transcripts.
Edge cases: 07:59/08:00/19:00 boundaries, cross-timezone same instant, disclosure at 30.0 s vs 30.1 s, "don't call me after 6 pm" (not an opt-out), customer abuse (not an agent violation), negated claims, spoken-digit Aadhaar, third party attempting verification, frequency reset at local midnight, opt-out affecting only that customer.

## 6. Empirical Benchmarks
Environment: 1 vCPU container, Python 3.12.3, synthetic data (seed 7, 20,000 calls, ~15 % flagged).
- Throughput: 100,000 calls in 26.2 s = **3,823 calls/s** (average requirement: 1.16/s).
- Per-call latency: p50 255 µs, p95 393 µs, p99 457 µs.
- Accuracy (micro): clean & adversarial subsets precision 1.00 / recall 1.00; **holdout (unseen paraphrases) recall 0.086**; overall precision 1.00, recall 0.962.
- Drift: injected THREAT regression (6× rate) alerted in 9 windows; no alerts without it.
Caveat: I wrote both rules and simulator, so clean/adversarial scores are optimistic; holdout recall is the honest generalisation signal.

## 7. Trade-Off Analysis & Scalability
Trade-offs: rules vs. semantic coverage; whole-run in-memory stateful pass vs. streaming; end-of-call hours check is conservative (flags calls ending 19:01).
At 10× (1M calls/day, ~12/s average, bursts higher) CPU is still ample; bottlenecks are (a) in-memory per-customer ledger and sort, (b) a semantic second stage, which dominates cost. Remediation: stream via a log partitioned by `customer_id` (stateful rules stay shard-local, ledger in Redis/RocksDB), and an async LLM/classifier tier on flagged/uncertain/sampled calls, with its labels feeding holdout metrics.

## 8. AI Assistance Audit Log
Tool: Claude (Anthropic) generated the initial code; I reviewed and ran it.
Flaws found and fixed:
1. **Negation bug:** `or` was treated as ending negation scope, so "cannot offer any waiver *or* discount" flagged FALSE_CLAIM (729 false positives, precision 0.16). Diagnosed by counting false-positive evidence strings; removed `or` from the pivot set and added a regression test.
2. **Simulator label bug:** threats were planted after a compliant opt-out goodbye, creating real DNC violations the ground truth did not label. Fixed ordering.
3. **Drift false alarms:** 26 alerts from diurnal patterns in scheduler rules; restricted monitoring to agent-behaviour rules and raised thresholds.
4. Fuzzy matching initially turned "policy" into "police"; added an allowlist.
