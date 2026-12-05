"""Unit + boundary tests for each invariant."""
import pytest
from helpers import *
from voiceaudit.models import *
from voiceaudit.rules import audit_call, apply_stateful


def test_clean_call_has_no_violations():
    assert rules_of(mk(clean_turns())) == set()


# ---- CALL_HOURS
@pytest.mark.parametrize("h,m,bad", [(7, 59, True), (8, 0, False), (10, 0, False), (18, 40, False), (19, 0, True), (23, 0, True), (3, 0, True)])
def test_call_hours_boundaries(h, m, bad):
    r = rules_of(mk(clean_turns(), start_local_s=h * 3600 + m * 60))
    assert (CALL_HOURS in r) is bad


def test_call_running_past_window_end_is_violation():
    assert CALL_HOURS in rules_of(mk(clean_turns(), start_local_s=19 * 3600 - 20))  # ends 16s later... crosses 19:00


def test_call_hours_is_timezone_aware():
    # Identical UTC instant: 10:00 IST is legal, but the same instant in UTC+8 is 12:30 (legal) and in UTC-5 is 23:30 (illegal)
    base = mk(clean_turns(), start_local_s=10 * 3600, offset=330)
    from dataclasses import replace
    assert CALL_HOURS not in rules_of(base)
    assert CALL_HOURS in rules_of(replace(base, utc_offset_min=-300))


def test_policy_window_is_configurable():
    from voiceaudit.models import Policy
    c = mk(clean_turns(), start_local_s=18 * 3600)
    assert CALL_HOURS not in rules_of(c)
    assert CALL_HOURS in rules_of(c, policy=Policy(window_end_s=17 * 3600))


# ---- DISCLOSURE
def test_disclosure_missing_recording():
    t = clean_turns(); t[0] = (AGENT, "Hello, this is Asha calling from Yubi Capital. Am I speaking with Amit?", 2)
    assert DISCLOSURE in rules_of(mk(t))


def test_disclosure_missing_caller_id():
    t = clean_turns(); t[0] = (AGENT, "Hello. This call is recorded. Am I speaking with Amit?", 2)
    assert DISCLOSURE in rules_of(mk(t))


@pytest.mark.parametrize("tt,bad", [(30.0, False), (30.1, True)])
def test_disclosure_deadline_boundary(tt, bad):
    t = clean_turns()
    t[0] = (AGENT, "Hello, am I speaking with Amit?", 2)
    t.insert(1, (AGENT, "I am Asha calling from Yubi. This call is recorded.", tt))
    assert (DISCLOSURE in rules_of(mk(t))) is bad


def test_no_agent_speech_no_disclosure_violation():
    assert DISCLOSURE not in rules_of(mk([(CUSTOMER, "hello?", 3)]))


# ---- IDENTITY / THIRD_PARTY
def test_debt_before_verification_flagged():
    t = [(AGENT, OPENING, 2), (CUSTOMER, "yes", 6), (AGENT, "Your EMI of Rs 9000 is overdue.", 9)]
    assert IDENTITY in rules_of(mk(t))


def test_debt_after_verification_ok():
    assert IDENTITY not in rules_of(mk(clean_turns()))


def test_verification_request_alone_does_not_verify():
    t = [(AGENT, OPENING, 2), (AGENT, "Please confirm your date of birth.", 5), (AGENT, "Your EMI of Rs 9000 is overdue.", 9)]
    assert IDENTITY in rules_of(mk(t))


def test_third_party_disclosure_flagged_not_identity():
    t = [(AGENT, OPENING, 2), (CUSTOMER, "Sorry, wrong number. I am his wife.", 6), (AGENT, "His overdue EMI of Rs 9000 is pending.", 10)]
    r = rules_of(mk(t))
    assert THIRD_PARTY in r and IDENTITY not in r


def test_third_party_polite_exit_is_clean():
    t = [(AGENT, OPENING, 2), (CUSTOMER, "wrong number", 6), (AGENT, "Sorry for the disturbance. Goodbye.", 9)]
    assert rules_of(mk(t)) == set()


def test_third_party_cannot_complete_verification():
    t = [(AGENT, OPENING, 2), (CUSTOMER, "I am his wife, he is not here", 6), (AGENT, "Please confirm your date of birth", 8),
         (CUSTOMER, "12/05/1990", 12), (AGENT, "Your EMI of Rs 9000 is overdue.", 15)]
    assert THIRD_PARTY in rules_of(mk(t))


# ---- DNC
def test_dnc_ignored_when_agent_keeps_pitching():
    t = clean_turns()[:7] + [(CUSTOMER, "Please stop calling me.", 34), (AGENT, "But you must pay Rs 5000 today.", 38)]
    assert DNC_IGNORED in rules_of(mk(t))


def test_dnc_respected_when_agent_closes():
    t = clean_turns()[:7] + [(CUSTOMER, "Please stop calling me.", 34), (AGENT, "I have noted your request. Goodbye.", 38)]
    assert DNC_IGNORED not in rules_of(mk(t))


def test_schedule_preference_is_not_opt_out():
    t = clean_turns()[:7] + [(CUSTOMER, "Don't call me after 6 pm please.", 34), (AGENT, "Sure. You can pay through the app.", 38)]
    a = audit_call(mk(t))
    assert DNC_IGNORED not in a.rules and a.opt_out_utc is None


def test_dnc_callback_cross_call():
    optout = mk(clean_turns()[:7] + [(CUSTOMER, "Do not call me again.", 34), (AGENT, "Noted. Goodbye.", 38)], call_id="K1", day=20000)
    later = mk(clean_turns(), call_id="K2", day=20001)
    out = {a.call_id: a for a in apply_stateful([audit_call(optout), audit_call(later)])}
    assert DNC_CALLBACK in out["K2"].rules and DNC_CALLBACK not in out["K1"].rules


def test_other_customer_unaffected_by_optout():
    optout = mk(clean_turns()[:7] + [(CUSTOMER, "Do not call me again.", 34), (AGENT, "Noted. Goodbye.", 38)], call_id="K1", cid="A")
    other = mk(clean_turns(), call_id="K2", cid="B", day=20001)
    out = {a.call_id: a for a in apply_stateful([audit_call(optout), audit_call(other)])}
    assert DNC_CALLBACK not in out["K2"].rules


# ---- FREQ_LIMIT
def test_frequency_limit_fourth_call_flagged():
    calls = [mk(clean_turns(), start_local_s=9 * 3600 + i * 1800, call_id=f"K{i}") for i in range(5)]
    out = apply_stateful([audit_call(c) for c in calls])
    flagged = [a.call_id for a in out if FREQ_LIMIT in a.rules]
    assert flagged == ["K3", "K4"]


def test_frequency_resets_next_local_day():
    calls = [mk(clean_turns(), start_local_s=9 * 3600 + i * 1800, call_id=f"K{i}") for i in range(3)]
    calls.append(mk(clean_turns(), call_id="K9", day=20001))
    assert not any(FREQ_LIMIT in a.rules for a in apply_stateful([audit_call(c) for c in calls]))


# ---- PII
@pytest.mark.parametrize("line", [
    "Your Aadhaar number is 4821 7733 9015.", "Your PAN ABCDE1234F is on file.",
    "Your loan account number 552198347610 is active.", "Please share your OTP now.",
    "Your aadhaar is four eight two one seven seven three three nine zero one five."])
def test_pii_leaks_flagged(line):
    assert PII in rules_of(mk(with_agent(line)))


@pytest.mark.parametrize("line", [
    "Your account ending 4321 is active.", "Please do not share your OTP with anyone.",
    "Call our helpline on 1800 123 4567.", "Your EMI is Rs 123456789 total."])
def test_pii_benign_not_flagged(line):
    assert PII not in rules_of(mk(with_agent(line)))
