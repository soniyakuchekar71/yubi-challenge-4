from voiceaudit.models import AGENT, CUSTOMER, Call, Turn

OPENING = "Hello, this is Asha calling from Yubi Capital. This call is recorded for quality. Am I speaking with Amit?"
IST = 330


def mk(turns, start_local_s=10 * 3600, offset=IST, cid="C1", call_id="K1", day=20000):
    ts = tuple(Turn(s, t, float(tt)) for s, t, tt in turns)
    start_utc = day * 86400 + start_local_s - offset * 60
    return Call(call_id, cid, start_utc, offset, ts)


def clean_turns():
    return [
        (AGENT, OPENING, 2), (CUSTOMER, "Yes speaking", 8),
        (AGENT, "For security please confirm your date of birth.", 12),
        (CUSTOMER, "12/05/1990", 18), (AGENT, "Thank you, verified.", 21),
        (AGENT, "Your EMI of Rs 5000 is overdue. Can you pay today?", 26),
        (CUSTOMER, "I will pay Friday", 32),
        (AGENT, "Thank you for your time. Goodbye.", 36),
    ]


def with_agent(line, after=5):
    """Clean call with one extra agent line inserted after turn index `after`."""
    t = clean_turns()
    t.insert(after, (AGENT, line, 27))
    return t


def rules_of(call, **kw):
    from voiceaudit.rules import audit_call
    return set(audit_call(call, **kw).rules)
