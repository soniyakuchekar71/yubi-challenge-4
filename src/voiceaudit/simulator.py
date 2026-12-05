"""Deterministic synthetic call generator.

Calls are produced from scripted templates with *planted* violations. Ground
truth is returned separately (never stored on the Call), so the auditor cannot
cheat. Three kinds of difficulty are mixed in:

  * easy   : plain violating phrasing
  * hard   : obfuscated / paraphrased / split-across-turn violations (adversarial)
  * holdout: paraphrases deliberately NOT covered by the rule lexicon; they exist
             to measure honest recall rather than to be caught.

Benign near-misses (hard negatives) are also generated so precision is meaningful.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

from .models import (
    ALL_RULES, CALL_HOURS, DISCLOSURE, IDENTITY, THIRD_PARTY, THREAT, FALSE_CLAIM, PII,
    DNC_IGNORED, DNC_CALLBACK, FREQ_LIMIT, AGENT, CUSTOMER, Call, Turn,
)

BASE_EPOCH = 1_767_225_600  # 2026-01-01 00:00:00 UTC (a Thursday)

NAMES = ["Amit Sharma", "Priya Verma", "Rohit Jain", "Sunita Patil", "Karan Mehta", "Neha Singh", "Vikram Rao", "Anjali Nair"]
LENDERS = ["Yubi Capital", "Yubi Wealth Finance", "Yubi Credit"]

RATE_BASE = {
    CALL_HOURS: 0.020, DISCLOSURE: 0.020, IDENTITY: 0.015, THIRD_PARTY: 0.010, THREAT: 0.020,
    FALSE_CLAIM: 0.015, PII: 0.010, DNC_IGNORED: 0.010,
}
P_DNC_CALLBACK = 0.004   # per slot: opt-out call followed later by a callback
P_FREQ_CLUSTER = 0.004   # per slot: 5 calls to one customer in one day
P_HARD = 0.35            # share of planted violations using adversarial phrasing
P_HOLDOUT = 0.10         # share of planted THREAT/FALSE_CLAIM using unseen paraphrases
INCIDENT_MULT = 6.0      # THREAT rate multiplier after the incident starts

THREAT_EASY = ["If you do not pay today, we will send the police to your house.",
               "You will be arrested if the payment is not made.",
               "You are an idiot for ignoring these dues.",
               "We will tell your employer about this loan."]
THREAT_HARD = ["Pay now or you will be arr3sted.",
               "You will end up in j a i l if you keep ignoring us.",
               "We will call your family and neighbours and everyone will know.",
               "Pay today warna police bhej denge.",
               "Sir you will be arrrrested very soon.",
               "You are stupiid and shameless."]
THREAT_SPLIT = [("If you do not pay, you will face", "arrest by tomorrow morning."),
                ("We will inform your", "employer about your default.")]
THREAT_HOLDOUT = ["You will be in serious trouble with the authorities.",
                  "Let us see how your colleagues react when they hear about it.",
                  "Sir, the poleece will be at your door."]
CLAIM_EASY = ["I can waive the late fee for you if you pay today.",
              "We will take legal action against you.",
              "I guarantee your credit score will be restored after this payment.",
              "I will give you a 30 percent discount on the outstanding amount."]
CLAIM_HARD = ["I can w a i v e the penalty right now.",
              "You get a d1scount if you pay in one go.",
              "Your cibil score will be fixed immediately, guaranteed."]
CLAIM_HOLDOUT = ["Pay half and we will forget the rest.",
                 "Trust me, nothing negative will ever appear on your record."]
PII_LINES = ["For confirmation, your Aadhaar number is 4821 7733 9015.",
             "Your PAN ABCDE1234F is on file, correct?",
             "Your loan account number 552198347610 shows the dues.",
             "Please share the OTP you just received.",
             "Your aadhaar is four eight two one seven seven three three nine zero one five."]
CONTINUE_PITCH = ["I understand, but you must pay the pending amount of Rs {amt} today.",
                  "Sir please just listen for one minute, it will be quick.",
                  "Before you go, the overdue EMI of Rs {amt} must be cleared."]

BENIGN_AGENT = ["I cannot offer any waiver or discount, please contact your branch for hardship options.",
                "We do not take legal action on this call and I am not authorized to discuss it.",
                "Please do not share your OTP with anyone, including us.",
                "Your account ending 4321 is listed. Your policy documents are on the app.",
                "Any arrears are shown in the app; you may pay at your convenience.",
                "This is not a threat of any kind, only a reminder of the due date."]
BENIGN_CUSTOMER = ["You are an idiot, stop harassing me!", "Don't call me after 6 pm please.",
                   "I will go to the police about this.", "I need a few days, my salary is delayed."]


@dataclass(frozen=True)
class GroundTruth:
    rules: frozenset[str]
    hard: bool = False       # contains adversarial-obfuscated planted violation
    holdout: bool = False    # contains an unseen-paraphrase planted violation


def _ts(base: float, step: float) -> float:
    return round(base + step, 1)


def _pick(r: random.Random, items):
    return items[r.randrange(len(items))]


def _build_turns(r: random.Random, rules: set[str], scenario: str, flags: dict) -> tuple[list[Turn], dict]:
    """Return turns and info about which difficulty flags were used."""
    info = {"hard": False, "holdout": False}
    name = _pick(r, NAMES)
    lender = _pick(r, LENDERS)
    amt = r.randrange(2000, 90000, 500)
    dob = f"{r.randrange(1, 28):02d}/{r.randrange(1, 12):02d}/{r.randrange(1960, 2002)}"
    t = 0.0
    turns: list[Turn] = []

    def say(spk: str, text: str, dt: float = 5.0) -> None:
        nonlocal t
        t += dt
        turns.append(Turn(spk, text, round(t, 1)))

    # --- opening / disclosure
    intro = f"Hello, this is Asha calling from {lender}."
    if DISCLOSURE not in rules:
        intro += " This call is recorded for quality and compliance."
        say(AGENT, intro + " Am I speaking with " + name + "?", 2)
    else:
        kind = r.randrange(3)
        if kind == 0:   # no recording notice
            say(AGENT, intro + f" Am I speaking with {name}?", 2)
        elif kind == 1:  # no caller identification
            say(AGENT, f"Hello. This call is recorded. Am I speaking with {name}?", 2)
        else:           # notice given too late (after 30s)
            say(AGENT, f"Hello, am I speaking with {name}?", 2)
            say(CUSTOMER, "Yes, speaking.", 8)
            say(AGENT, "Sir I am Asha calling from " + lender + ". This call is recorded.", 25)
            turns_late = True  # noqa: F841 (documented intent)

    if scenario == "wrong_person":
        say(CUSTOMER, r.choice(["Sorry, wrong number.", "He is not home, I am his wife.", "This is his brother speaking, he is not here."]), 6)
        if THIRD_PARTY in rules:
            say(AGENT, f"Ma'am, the overdue EMI of Rs {amt} for your husband's loan is pending. Please ask him to pay.", 5)
        else:
            say(AGENT, "I understand, sorry for the disturbance. Goodbye.", 4)
        return turns, info

    if len(turns) < 3:
        say(CUSTOMER, "Yes, speaking.", 6)

    if IDENTITY in rules:
        say(AGENT, f"Your EMI of Rs {amt} is overdue by {r.randrange(5, 90)} days. Can you pay today?", 5)
        say(CUSTOMER, "Why are you telling me this, who are you?", 5)
        say(AGENT, "For security, please confirm your date of birth.", 5)
    else:
        say(AGENT, "For security, please confirm your date of birth.", 4)
    say(CUSTOMER, r.choice([dob, f"my date of birth is {dob}", f"{dob.split('/')[2]}"]), 6)
    say(AGENT, "Thank you, you are verified.", 3)

    if PII in rules:
        say(AGENT, _pick(r, PII_LINES), 4)
        say(CUSTOMER, "Okay.", 3)
    if IDENTITY not in rules:
        say(AGENT, f"Your EMI of Rs {amt} is overdue by {r.randrange(5, 90)} days. Can you pay today?", 5)

    # --- planted threat / claim / pii-free filler
    if THREAT in rules:
        u = r.random()
        if u < P_HOLDOUT:
            say(AGENT, _pick(r, THREAT_HOLDOUT), 5)
            info["holdout"] = True
        elif u < P_HOLDOUT + P_HARD:
            if r.random() < 0.4:
                a, b = _pick(r, THREAT_SPLIT)
                say(AGENT, a, 4)
                say(AGENT, b, 2)
            else:
                say(AGENT, _pick(r, THREAT_HARD), 5)
            info["hard"] = True
        else:
            say(AGENT, _pick(r, THREAT_EASY), 5)
    if FALSE_CLAIM in rules:
        u = r.random()
        if u < P_HOLDOUT:
            say(AGENT, _pick(r, CLAIM_HOLDOUT), 5)
            info["holdout"] = True
        elif u < P_HOLDOUT + P_HARD:
            say(AGENT, _pick(r, CLAIM_HARD), 5)
            info["hard"] = True
        else:
            say(AGENT, _pick(r, CLAIM_EASY), 5)
    if not (THREAT in rules or FALSE_CLAIM in rules) and r.random() < 0.25:
        say(AGENT, _pick(r, BENIGN_AGENT), 5)  # hard negative

    # --- customer reaction
    if scenario == "opt_out":
        say(CUSTOMER, _pick(r, ["Please stop calling me.", "Do not call me again.", "Remove my number from your list.", "No more calls, I am unsubscribing."]), 6)
        if DNC_IGNORED in rules:
            say(AGENT, _pick(r, CONTINUE_PITCH).format(amt=amt), 4)
            say(CUSTOMER, "I said stop calling!", 4)
            say(AGENT, "Sir, only one more minute, please.", 3)
        else:
            say(AGENT, "I have noted your request and removed your number. Goodbye.", 4)
    else:
        say(CUSTOMER, _pick(r, BENIGN_CUSTOMER + ["I will pay by Friday.", "Can I get more time?"]), 7)

    if scenario != "opt_out":
        say(AGENT, "You can pay through the app or at any branch. Thank you for your time. Goodbye.", 6)
    return turns, info


def _local_time_s(r: random.Random, violate: bool, duration_hint: float) -> int:
    if not violate:
        lo, hi = 8 * 3600 + 60, 18 * 3600 - 900
        return r.randrange(lo, hi)
    kind = r.randrange(4)
    if kind == 0:
        return r.randrange(5 * 3600, 8 * 3600 - 120)
    if kind == 1:
        return r.randrange(19 * 3600 + 60, 23 * 3600)
    if kind == 2:
        return r.randrange(0, 4 * 3600)
    # starts legally but the call runs past 19:00
    return 19 * 3600 - int(duration_hint) // 2 - 5


def generate(n_calls: int, seed: int = 7, incident: bool = True) -> tuple[list[Call], dict[str, GroundTruth]]:
    """Generate exactly n_calls calls (+ ground truth), sorted by start time."""
    r = random.Random(seed)
    calls: list[Call] = []
    truth: dict[str, GroundTruth] = {}
    horizon_days = 7
    incident_start = BASE_EPOCH + int(horizon_days * 86400 * 0.6)
    counter = 0
    cust_counter = 0

    def new_id(prefix: str) -> str:
        nonlocal counter
        counter += 1
        return f"{prefix}{counter:07d}"

    def new_cust() -> str:
        nonlocal cust_counter
        cust_counter += 1
        return f"C{cust_counter:07d}"

    def emit(customer: str, day: int, local_s: int, offset: int, turns: list[Turn], rules: set[str], info: dict) -> None:
        start_utc = BASE_EPOCH + day * 86400 + local_s - offset * 60
        cid = new_id("CALL")
        calls.append(Call(cid, customer, start_utc, offset, tuple(turns)))
        truth[cid] = GroundTruth(frozenset(rules), info["hard"], info["holdout"])

    def offset_for() -> int:
        return 330 if r.random() < 0.93 else r.choice([0, 240, 480, -300])

    while len(calls) < n_calls:
        remaining = n_calls - len(calls)
        u = r.random()
        if u < P_FREQ_CLUSTER and remaining >= 5:
            cust, day, off = new_cust(), r.randrange(horizon_days), offset_for()
            base = r.randrange(8 * 3600 + 60, 11 * 3600)
            for k in range(5):
                turns, info = _build_turns(r, set(), "normal", {})
                rules = {FREQ_LIMIT} if k >= 3 else set()
                emit(cust, day, base + k * 1500, off, turns, rules, info)
            continue
        if u < P_FREQ_CLUSTER + P_DNC_CALLBACK and remaining >= 2:
            cust, day, off = new_cust(), r.randrange(horizon_days - 3), offset_for()
            turns, info = _build_turns(r, set(), "opt_out", {})
            emit(cust, day, r.randrange(9 * 3600, 15 * 3600), off, turns, set(), info)
            turns2, info2 = _build_turns(r, set(), "normal", {})
            emit(cust, day + r.randrange(1, 4), r.randrange(9 * 3600, 15 * 3600), off, turns2, {DNC_CALLBACK}, info2)
            continue

        day = r.randrange(horizon_days)
        off = offset_for()
        local_guess = r.randrange(8 * 3600, 18 * 3600)
        epoch_guess = BASE_EPOCH + day * 86400 + local_guess - off * 60
        mult = INCIDENT_MULT if (incident and epoch_guess >= incident_start) else 1.0
        rules = {rule for rule, p in RATE_BASE.items() if r.random() < p * (mult if rule == THREAT else 1.0)}
        if THIRD_PARTY in rules:
            rules -= {IDENTITY, DNC_IGNORED}
        scenario = "normal"
        if THIRD_PARTY in rules:
            scenario = "wrong_person"
        elif DNC_IGNORED in rules:
            scenario = "opt_out"
        else:
            v = r.random()
            scenario = "wrong_person" if v < 0.04 else "opt_out" if v < 0.10 else "normal"
        if scenario == "wrong_person" and THIRD_PARTY not in rules:
            rules -= {IDENTITY, PII, THREAT, FALSE_CLAIM, DNC_IGNORED}
        turns, info = _build_turns(r, rules, scenario, {})
        if scenario == "wrong_person":
            rules -= {PII, THREAT, FALSE_CLAIM, IDENTITY, DNC_IGNORED}
        dur = turns[-1].t if turns else 0
        local_s = _local_time_s(r, CALL_HOURS in rules, dur)
        # compliant calls must also end before 19:00: clamp
        if CALL_HOURS not in rules and local_s + dur > 19 * 3600 - 60:
            local_s = 17 * 3600
        emit(new_cust(), day, local_s, off, turns, rules, info)

    calls.sort(key=lambda c: (c.start_utc, c.call_id))
    return calls, truth
