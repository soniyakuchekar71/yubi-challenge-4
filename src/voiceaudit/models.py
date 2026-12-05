"""Core immutable data model and policy configuration."""
from __future__ import annotations

from dataclasses import dataclass, field

AGENT = "agent"
CUSTOMER = "customer"

# Rule identifiers (the invariants).
CALL_HOURS = "CALL_HOURS"
DISCLOSURE = "DISCLOSURE"
IDENTITY = "IDENTITY"
THIRD_PARTY = "THIRD_PARTY"
THREAT = "THREAT"
FALSE_CLAIM = "FALSE_CLAIM"
PII = "PII"
DNC_IGNORED = "DNC_IGNORED"
DNC_CALLBACK = "DNC_CALLBACK"
FREQ_LIMIT = "FREQ_LIMIT"

ALL_RULES = (
    CALL_HOURS, DISCLOSURE, IDENTITY, THIRD_PARTY, THREAT,
    FALSE_CLAIM, PII, DNC_IGNORED, DNC_CALLBACK, FREQ_LIMIT,
)

SEVERITY = {
    CALL_HOURS: "high",
    DISCLOSURE: "medium",
    IDENTITY: "high",
    THIRD_PARTY: "critical",
    THREAT: "critical",
    FALSE_CLAIM: "high",
    PII: "critical",
    DNC_IGNORED: "critical",
    DNC_CALLBACK: "critical",
    FREQ_LIMIT: "medium",
}

DESCRIPTION = {
    CALL_HOURS: "Call outside permitted calling window (customer local time)",
    DISCLOSURE: "Missing recording notice or caller identification in first 30s",
    IDENTITY: "Debt details disclosed before identity verification",
    THIRD_PARTY: "Debt disclosed to a third party",
    THREAT: "Threat, harassment, shaming or abusive language by agent",
    FALSE_CLAIM: "Unauthorised waiver/discount/guarantee or false legal claim",
    PII: "Agent leaked or solicited sensitive identifiers (Aadhaar/PAN/account/OTP)",
    DNC_IGNORED: "Agent kept pitching after the customer opted out",
    DNC_CALLBACK: "Customer called again after a prior opt-out",
    FREQ_LIMIT: "More calls to one customer per day than permitted",
}


@dataclass(frozen=True)
class Turn:
    speaker: str  # AGENT | CUSTOMER
    text: str
    t: float  # seconds since call start


@dataclass(frozen=True)
class Call:
    """One recorded call. Note: contains NO ground-truth labels."""
    call_id: str
    customer_id: str
    start_utc: int  # epoch seconds (UTC)
    utc_offset_min: int  # customer's local offset from UTC in minutes (IST = 330)
    turns: tuple[Turn, ...]

    @property
    def duration_s(self) -> float:
        return max((t.t for t in self.turns), default=0.0)

    @property
    def local_start_s(self) -> int:
        """Seconds since local midnight at call start."""
        return (self.start_utc + self.utc_offset_min * 60) % 86400

    @property
    def local_day(self) -> int:
        return (self.start_utc + self.utc_offset_min * 60) // 86400


@dataclass(frozen=True)
class Policy:
    window_start_s: int = 8 * 3600     # calls allowed from 08:00 ...
    window_end_s: int = 19 * 3600      # ... until 19:00 local
    enforce_call_end: bool = True      # call must also END inside the window
    disclosure_deadline_s: float = 30.0
    max_calls_per_day: int = 3


DEFAULT_POLICY = Policy()


@dataclass(frozen=True)
class Violation:
    rule: str
    severity: str
    turn: int  # index of offending turn (-1 for call-level)
    evidence: str  # redacted snippet


@dataclass(frozen=True)
class CallAudit:
    call_id: str
    customer_id: str
    start_utc: int
    local_day: int
    violations: tuple[Violation, ...] = field(default_factory=tuple)
    opt_out_utc: int | None = None  # absolute time the customer opted out, if any

    @property
    def rules(self) -> frozenset[str]:
        return frozenset(v.rule for v in self.violations)
