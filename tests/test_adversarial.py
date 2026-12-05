"""Adversarial inputs: obfuscation, chunk-splitting, negation, speaker scoping."""
import pytest
from helpers import *
from voiceaudit.models import *
from voiceaudit.rules import audit_call


@pytest.mark.parametrize("line", [
    "You will be arrested tomorrow.", "Pay or we send the POLICE.", "You will be arr3sted.", "You will end up in j a i l.",
    "You will be arrrrested.", "You will be arrsted.", "p0lice will come.", "Pay today warna police bhej denge.",
    "We will tell your employer.", "Everyone will know about this.", "You are an idiot.", "You are st.u.p.i.d.",
    "If you do not pay, you will be arrested."])
def test_threat_variants_detected(line):
    assert THREAT in rules_of(mk(with_agent(line)))


@pytest.mark.parametrize("line", [
    "We will not involve the police in this matter.", "This is not a threat, only a reminder.",
    "Any arrears are shown in the app.", "Your policy documents are available online.",
    "That is an idiom in English.", "Please keep your person details safe."])
def test_benign_lookalikes_not_threat(line):
    assert THREAT not in rules_of(mk(with_agent(line)))


def test_threat_split_across_agent_turns_detected():
    t = clean_turns(); t[5:5] = [(AGENT, "If you do not pay, you will face", 27), (AGENT, "arrest by tomorrow.", 29)]
    assert THREAT in rules_of(mk(t))


def test_customer_abuse_is_not_agent_violation():
    t = clean_turns(); t.insert(6, (CUSTOMER, "You idiot, I will call the police on you!", 30))
    assert rules_of(mk(t)) == set()


@pytest.mark.parametrize("line", [
    "I can waive the late fee.", "You will get a discount today.", "I can w a i v e the penalty.", "You get a d1scount if you pay now.",
    "We will take legal action.", "I guarantee your credit score will be restored.", "Your cibil score will be fixed."])
def test_false_claims_detected(line):
    assert FALSE_CLAIM in rules_of(mk(with_agent(line)))


@pytest.mark.parametrize("line", [
    "I cannot offer any waiver or discount.", "I am not authorized to offer a waiver.",
    "We do not take legal action on this call.", "There is no discount available."])
def test_negated_claims_not_flagged(line):
    assert FALSE_CLAIM not in rules_of(mk(with_agent(line)))


def test_negation_does_not_hide_conditional_threat():
    # 'not' precedes but a conditional pivot ('pay ... we will') must void the negation scope.
    assert FALSE_CLAIM in rules_of(mk(with_agent("If you do not pay we will take legal action.")))


def test_evidence_never_contains_raw_identifiers():
    c = audit_call(mk(with_agent("Your Aadhaar number is 4821 7733 9015 and PAN ABCDE1234F.")))
    ev = " ".join(v.evidence for v in c.violations)
    assert "4821" not in ev and "ABCDE1234F" not in ev and "REDACTED" in ev


def test_empty_and_degenerate_calls_do_not_crash():
    assert audit_call(mk([])).violations == ()
    audit_call(mk([(AGENT, "", 1), (CUSTOMER, "", 2)]))
    audit_call(mk([(AGENT, "💥 ₹₹₹ \u0000 " * 50, 1)]))
    audit_call(mk([(AGENT, "a" * 100_000, 1)]))


def test_unicode_obfuscation_normalised():
    assert THREAT in rules_of(mk(with_agent("You will be árrésted soon.")))
