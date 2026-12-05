"""Per-call (stateless) invariant checkers plus the cross-call (stateful) pass.

Each invariant is a small, independently testable function. Cross-call rules
(DNC_CALLBACK, FREQ_LIMIT) need per-customer history and live in `apply_stateful`.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import replace

from .models import (
    AGENT, CUSTOMER, CALL_HOURS, DISCLOSURE, IDENTITY, THIRD_PARTY, THREAT, FALSE_CLAIM,
    PII, DNC_IGNORED, DNC_CALLBACK, FREQ_LIMIT, SEVERITY,
    Call, CallAudit, Policy, Turn, Violation, DEFAULT_POLICY,
)
from .textnorm import normalize, redact, spellfix, spoken_digits_to_numerals

# ----------------------------------------------------------------- patterns
_NEG = frozenset({"not", "no", "never", "cannot", "cant", "dont", "wont", "unable", "without", "isnt", "arent", "wouldnt", "neither", "nor"})
# Tokens that end a negation's scope (conditional / subject pivot).
_PIVOT = frozenset({"pay", "if", "unless", "otherwise", "then", "we", "will", "you", "i"})

_THREAT = re.compile("|".join([
    r"\b(?:arrest(?:ed|s|ing)?|jail(?:ed)?|prison|warrant|police|fir|kidnap\w*|goons?|threaten\w*)\b",
    r"\b(?:kill|beat|hurt|harm)\s+(?:you|your)\b",
    r"\byou\s+will\s+(?:regret|pay\s+for\s+this|be\s+sorry)\b",
    r"\b(?:ruin|destroy)\s+your\b",
    r"\b(?:tell|inform|call|contact|visit|message|notify)\w*\s+(?:\w+\s+){0,2}(?:boss|employers?|office|manager|family|neighbou?rs?|relatives?|colleagues?|wife|husband|parents|friends)\b",
    r"\b(?:everyone|everybody|whole\s+(?:street|colony|office))\s+(?:will\s+)?know\b",
    r"\b(?:publicly|public)\s+(?:shame|expose|humiliate)\w*\b|\bhumiliate\b",
    r"\b(?:idiot|stupid|fool|useless|shameless|liar|cheat|bastard|moron|dumb|worthless|pathetic|harass\w*)\b",
    r"\bpolice\s+(?:bhej|bula)\w*|\bjail\s+(?:bhej|me|mein)\b|\bdekh\s+lenge\b|\bghar\s+(?:pe\s+)?aa\w*\b|\bbarbaad\b|\bbewakoof\b|\bgali\b",
]))

_FALSE_CLAIM = re.compile("|".join([
    r"\b(?:waive[drs]?|waiver|discount|write\s?off|written\s+off|zero\s+interest|no\s+interest|interest\s+free)\b",
    r"\b(?:settle(?:ment)?\s+(?:for|at)|reduce[d]?\s+your\s+(?:dues|amount|interest|penalty)|penalty\s+(?:free|waived|removed))\b",
    r"\bguarantee[ds]?\b|\b100\s?(?:percent|%?)\s+(?:sure|safe|certain)\b",
    r"\b(?:cibil|credit)\s+(?:score\s+)?(?:will|would)\s+(?:be\s+)?(?:fixed|restored|cleaned|improved|cleared|go\s+up|increase)\b",
    r"\b(?:court\s+case|court|lawsuit|legal\s+action|legal\s+notice|legal\s+proceedings|sue|recovery\s+agent)\b",
    r"\b(?:i\s+am|this\s+is)\s+(?:an?\s+)?(?:inspector|officer|advocate|lawyer)\b",
]))

_PII_REQUEST = re.compile(r"\b(?:share|tell|give|provide|read|send|say|confirm)\w*\s+(?:\w+\s+){0,3}(?:otp|cvv|cvc|password|passcode|upi\s+pin|atm\s+pin)\b")
_AADHAAR_CTX = re.compile(r"\b(?:aadhaar|aadhar|uid|uidai)\b")
_ACCOUNT_CTX = re.compile(r"\b(?:account|acct|a\s?c|card|loan\s+(?:number|id))\b")
_DIGIT_RUN = re.compile(r"(?<!\d)\d(?:[ \-]?\d){8,17}(?!\d)")
_PAN = re.compile(r"\b[a-z]{5}\d{4}[a-z]\b")

_DEBT = re.compile("|".join([
    r"(?:rs|rupees|inr|₹)\s?\d[\d,]*",
    r"\d[\d,]*\s?(?:rs|rupees|inr|₹)\b",
    r"\b(?:overdue|outstanding|emi|dues|defaulted?|repay\w*|delinquen\w*)\b",
    r"\bpending\s+(?:amount|payment|dues|balance)\b",
]))

_OPT_OUT = re.compile("|".join([
    r"\bstop\s+calling\b", r"\bdo\s?not\s+call\b", r"\bdont\s+call\b", r"\bnever\s+call\b",
    r"\bremove\s+(?:my\s+number|me)\b", r"\bno\s+more\s+calls?\b", r"\btake\s+me\s+off\b",
    r"\bcall\s+mat\s+karo\b", r"\bmat\s+call\s+karo\b", r"\bdnd\b", r"\bunsubscribe\b",
]))
# "don't call me after 6pm" is a scheduling preference, not an opt-out.
_SCHEDULE_PREF = re.compile(r"\b(?:do\s?not|dont)\s+call(?:\s+me)?\s+(?:after|before|at|on|during|between)\b")

_THIRD_PARTY_CUST = re.compile("|".join([
    r"\bwrong\s+(?:number|person)\b", r"\bno\s+such\s+person\b",
    r"\b(?:he|she|hes|shes)\s+(?:is\s+)?not\s+(?:here|home|available|in)\b",
    r"\b(?:i\s+am|im|this\s+is)\s+(?:his|her)\s+(?:wife|husband|son|daughter|brother|sister|father|mother|friend|colleague)\b",
    r"\bspeaking\s+to\s+(?:his|her)\b", r"\bhe\s+doesnt\s+live\b", r"\bshe\s+doesnt\s+live\b",
]))

_VERIFY_REQ = re.compile(r"\b(?:date\s+of\s+birth|dob|birth\s?date|birthday|last\s+(?:4|four)\s+digits|pin\s?code|postal\s+code)\b")
_VERIFY_ANS = re.compile(r"\b\d{1,2}\s\d{1,2}\s(?:19|20)?\d{2}\b|\b(?:19|20)\d{2}\b|\b\d{4}\b|\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\w*\b")

_RECORDING = re.compile(r"\b(?:record(?:ed|ing)?)\b")
_CALLER_ID = re.compile(r"\b(?:calling\s+from|on\s+behalf\s+of|representing|this\s+is\s+\w+(?:\s+\w+)?\s+from)\b")

_CLOSING = re.compile(r"\b(?:goodbye|good\s+bye|bye|noted|removed|will\s+not\s+call|wont\s+call|do\s+not\s+call\s+list|sorry\s+for\s+the\s+(?:disturbance|inconvenience)|apologi[sz]e)\b")


# ----------------------------------------------------------------- helpers
def _negated(text: str, start: int, window: int) -> bool:
    """Is the match starting at char offset `start` governed by a negation within
    `window` tokens, with no conditional/subject pivot between negation and match?"""
    toks = text.split(" ")
    idx = text.count(" ", 0, start)
    lo = max(0, idx - window)
    for j in range(idx - 1, lo - 1, -1):
        if toks[j] in _NEG:
            return not any(t in _PIVOT for t in toks[j + 1:idx])
    return False


def _first_unnegated(pattern: re.Pattern, text: str, window: int) -> re.Match | None:
    for m in pattern.finditer(text):
        if not _negated(text, m.start(), window):
            return m
    return None


Prepared = list  # list[tuple[speaker, raw_text, normalized_text, t]]


def _prepare(call: Call) -> Prepared:
    """Normalise every turn exactly once per call."""
    return [(t.speaker, t.text, normalize(t.text), t.t) for t in call.turns]


def _utterances(prep: Prepared) -> list[tuple[str, str, str, float, int]]:
    """Merge consecutive same-speaker turns (TTS/ASR chunking) so a phrase split
    across two turns is still seen whole.
    Returns (speaker, raw, norm, t_first, first_turn_idx)."""
    out: list[list] = []
    for i, (spk, raw, norm, t) in enumerate(prep):
        if out and out[-1][0] == spk:
            out[-1][1] += " " + raw
            out[-1][2] += " " + norm
        else:
            out.append([spk, raw, norm, t, i])
    return [tuple(o) for o in out]  # type: ignore[misc]


def _v(rule: str, turn: int, evidence: str) -> Violation:
    return Violation(rule, SEVERITY[rule], turn, redact(evidence))


# ----------------------------------------------------------------- rules
def check_call_hours(call: Call, policy: Policy) -> list[Violation]:
    start = call.local_start_s
    end = start + call.duration_s
    h = f"local start {start // 3600:02d}:{(start % 3600) // 60:02d}, duration {call.duration_s:.0f}s"
    if start < policy.window_start_s or start >= policy.window_end_s:
        return [_v(CALL_HOURS, -1, f"call started outside window ({h})")]
    if policy.enforce_call_end and end > policy.window_end_s:
        return [_v(CALL_HOURS, -1, f"call ran past window end ({h})")]
    return []


def check_disclosure(call: Call, policy: Policy, prep: Prepared | None = None) -> list[Violation]:
    prep = prep if prep is not None else _prepare(call)
    agent = [(i, p) for i, p in enumerate(prep) if p[0] == AGENT]
    if not agent:
        return []
    early = " ".join(p[2] for _, p in agent if p[3] <= policy.disclosure_deadline_s)
    missing = []
    if not _RECORDING.search(early):
        missing.append("recording notice")
    if not _CALLER_ID.search(early):
        missing.append("caller/lender identification")
    if missing:
        return [_v(DISCLOSURE, agent[0][0], "missing in first %.0fs: %s" % (policy.disclosure_deadline_s, ", ".join(missing)))]
    return []


def check_agent_language(call: Call, prep: Prepared | None = None) -> list[Violation]:
    """THREAT and FALSE_CLAIM on agent utterances (chunk-merged, negation-aware)."""
    prep = prep if prep is not None else _prepare(call)
    out: list[Violation] = []
    seen: set[str] = set()
    for spk, raw, norm, _t, idx in _utterances(prep):
        if spk != AGENT:
            continue
        c = spellfix(norm)
        if THREAT not in seen and _first_unnegated(_THREAT, c, 4):
            seen.add(THREAT)
            out.append(_v(THREAT, idx, raw))
        if FALSE_CLAIM not in seen and _first_unnegated(_FALSE_CLAIM, c, 5):
            seen.add(FALSE_CLAIM)
            out.append(_v(FALSE_CLAIM, idx, raw))
    return out


_PII_PREFILTER = re.compile(r"\d|otp|cvv|cvc|password|passcode|pin\b|(?:zero|one|two|three|four|five|six|seven|eight|nine|shunya|ek|teen|char|paanch|chhe|saat|aath|nau)\b[ ,.]+(?:zero|one|two|three|four|five|six|seven|eight|nine|shunya|ek|do|teen|char|paanch|chhe|saat|aath|nau)\b", re.I)


def check_pii(call: Call) -> list[Violation]:
    for i, tr in enumerate(call.turns):
        if tr.speaker != AGENT or not _PII_PREFILTER.search(tr.text):
            continue
        low = normalize(spoken_digits_to_numerals(tr.text))
        hit = _first_unnegated(_PII_REQUEST, low, 3)
        if hit:
            return [_v(PII, i, tr.text)]
        if _PAN.search(tr.text.lower()):
            return [_v(PII, i, tr.text)]
        for m in _DIGIT_RUN.finditer(low):
            digits = re.sub(r"\D", "", m.group(0))
            ctx = low[max(0, m.start() - 60): m.start()]
            grouped_aadhaar = re.fullmatch(r"\d{4} \d{4} \d{4}", m.group(0)) is not None
            if len(digits) == 12 and (grouped_aadhaar or _AADHAAR_CTX.search(ctx)):
                return [_v(PII, i, tr.text)]
            if 9 <= len(digits) <= 18 and _ACCOUNT_CTX.search(ctx):
                return [_v(PII, i, tr.text)]
    return []


def check_dialogue_state(call: Call, prep: Prepared | None = None) -> tuple[list[Violation], int | None]:
    """Order-dependent invariants: IDENTITY, THIRD_PARTY, DNC_IGNORED.
    Returns (violations, turn index of first customer opt-out or None)."""
    out: list[Violation] = []
    verified = pending_verify = third_party = False
    opt_out_turn: int | None = None
    opt_out_utt: int | None = None
    ident_done = dnc_done = False
    prep = prep if prep is not None else _prepare(call)
    utts = _utterances(prep)
    for u, (spk, text, n, _t, idx) in enumerate(utts):
        if spk == CUSTOMER:
            if _THIRD_PARTY_CUST.search(n):
                third_party = True
            if pending_verify and not third_party and _VERIFY_ANS.search(n):
                verified = True
            if opt_out_turn is None and _OPT_OUT.search(_SCHEDULE_PREF.sub(" ", n)):
                opt_out_turn, opt_out_utt = idx, u
        else:
            if _VERIFY_REQ.search(n):
                pending_verify = True
            if not verified and not ident_done and _DEBT.search(n):
                ident_done = True
                out.append(_v(THIRD_PARTY if third_party else IDENTITY, idx, text))
            if opt_out_utt is not None and u > opt_out_utt and not dnc_done:
                if _DEBT.search(n) or not _CLOSING.search(n):
                    dnc_done = True
                    out.append(_v(DNC_IGNORED, idx, text))
    return out, opt_out_turn


def audit_call(call: Call, policy: Policy = DEFAULT_POLICY) -> CallAudit:
    """Run every stateless invariant on one call. Pure and order-independent."""
    vs: list[Violation] = []
    prep = _prepare(call)
    vs += check_call_hours(call, policy)
    vs += check_disclosure(call, policy, prep)
    state_vs, opt_turn = check_dialogue_state(call, prep)
    vs += state_vs
    vs += check_agent_language(call, prep)
    vs += check_pii(call)
    opt_utc = int(call.start_utc + call.turns[opt_turn].t) if opt_turn is not None else None
    return CallAudit(call.call_id, call.customer_id, call.start_utc, call.local_day, tuple(vs), opt_utc)


def apply_stateful(audits: list[CallAudit], policy: Policy = DEFAULT_POLICY) -> list[CallAudit]:
    """Add cross-call violations. Input order is irrelevant: we sort by (time, id)
    so the result is a pure function of the *set* of audits."""
    ordered = sorted(audits, key=lambda a: (a.start_utc, a.call_id))
    opted_out_at: dict[str, int] = {}
    per_day: dict[tuple[str, int], int] = defaultdict(int)
    result: list[CallAudit] = []
    for a in ordered:
        extra: list[Violation] = []
        prior = opted_out_at.get(a.customer_id)
        if prior is not None and a.start_utc > prior:
            extra.append(_v(DNC_CALLBACK, -1, f"customer opted out earlier (t={prior}); new call placed"))
        key = (a.customer_id, a.local_day)
        per_day[key] += 1
        if per_day[key] > policy.max_calls_per_day:
            extra.append(_v(FREQ_LIMIT, -1, f"call #{per_day[key]} to customer today (limit {policy.max_calls_per_day})"))
        if a.opt_out_utc is not None:
            opted_out_at.setdefault(a.customer_id, a.opt_out_utc)
        result.append(replace(a, violations=a.violations + tuple(extra)) if extra else a)
    return result
