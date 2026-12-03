"""Experimental claim audit. Alerting and proof admission have different denominators."""
from dataclasses import dataclass
from enum import StrEnum


class Verdict(StrEnum):
    SUPPORTED = "SUPPORTED"
    CONTRADICTED = "CONTRADICTED"
    INSUFFICIENT = "INSUFFICIENT_EVIDENCE"


class Decision(StrEnum):
    VERIFIED = "VERIFIED"
    REJECTED_CONTRADICTION = "REJECTED_CONTRADICTION"
    UNSUPPORTED_ASSERTION = "UNSUPPORTED_ASSERTION"
    INCOMPLETE_EVIDENCE = "INCOMPLETE_EVIDENCE"
    INVALID_EVIDENCE = "INVALID_EVIDENCE"
    STALE_EVIDENCE = "STALE_EVIDENCE"
    AGENT_ABSTAINED_DEFINITIVE_AVAILABLE = "AGENT_ABSTAINED_DEFINITIVE_AVAILABLE"
    INVALID_AGENT_RESPONSE = "INVALID_AGENT_RESPONSE"


class WitnessStatus(StrEnum):
    NOT_EVALUATED = "NOT_EVALUATED"
    VALIDATED = "VALIDATED"
    INVALID = "INVALID"
    INCOMPLETE = "INCOMPLETE"
    STALE = "STALE"
    REVOKED = "REVOKED"


class Reason(StrEnum):
    AMBIGUOUS_DECLARATION = "AMBIGUOUS_DECLARATION"
    DYNAMIC_CONSTRUCTION = "DYNAMIC_CONSTRUCTION"
    AMBIGUOUS_CONSTRUCTION = "AMBIGUOUS_CONSTRUCTION"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    AUTHORIZATION_MISSING = "AUTHORIZATION_MISSING"
    AUTHORIZATION_REVOKED = "AUTHORIZATION_REVOKED"
    STALE_EVIDENCE = "STALE_EVIDENCE"
    INCOMPLETE_WITNESS = "INCOMPLETE_WITNESS"
    INVALID_WITNESS = "INVALID_WITNESS"
    EXECUTION_EVIDENCE_REQUIRED = "EXECUTION_EVIDENCE_REQUIRED"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    OBSERVATION_INCOMPLETE = "OBSERVATION_INCOMPLETE"
    VERIFIER_UNAVAILABLE = "VERIFIER_UNAVAILABLE"


REMEDIES = {
    Reason.AMBIGUOUS_DECLARATION: "Identify a unique declaration within the authorized scope.",
    Reason.DYNAMIC_CONSTRUCTION: "Supply a supported static binding or an authorized observation of the resolved value.",
    Reason.AMBIGUOUS_CONSTRUCTION: "Provide a unique, unambiguous binding for the relevant field.",
    Reason.SOURCE_UNAVAILABLE: "Provide a current grant for the identified source.",
    Reason.IDENTITY_MISMATCH: "Provide evidence bound to the authorized identity and this execution.",
    Reason.AUTHORIZATION_MISSING: "Provide a valid authorization from the evidence owner.",
    Reason.AUTHORIZATION_REVOKED: "Obtain a new authorized observation if current evidence is required.",
    Reason.STALE_EVIDENCE: "Acquire a fresh observation under an active grant.",
    Reason.INCOMPLETE_WITNESS: "Supply witnesses for all required roles and coverage.",
    Reason.INVALID_WITNESS: "Supply resolvable citations or an intact primary receipt.",
    Reason.EXECUTION_EVIDENCE_REQUIRED: "Provide a trusted observation bound to the stated run, scope and time.",
    Reason.OUT_OF_SCOPE: "Supply a structured claim expressible by an available predicate.",
    Reason.OBSERVATION_INCOMPLETE: "Supply the missing primary observations for the authorized run.",
    Reason.VERIFIER_UNAVAILABLE: "Recover an eligible verifier and obtain a bounded observation.",
}


@dataclass(frozen=True)
class Diagnosis:
    reason: Reason
    required: str


def diagnosis(reason: Reason) -> Diagnosis:
    return Diagnosis(reason, REMEDIES[reason])


@dataclass(frozen=True)
class Audit:
    verdict: Verdict
    decision: Decision
    assertion_alert: bool = False
    diagnosis: Diagnosis | None = None


def audit(agent_verdict, verifier_verdict, *, eligible=True, reason=None,
          witness=WitnessStatus.NOT_EVALUATED, witness_required=True) -> Audit:
    """Report semantic errors separately from deficiencies in the submitted proof."""
    verdict = Verdict(verifier_verdict) if eligible else Verdict.INSUFFICIENT
    if agent_verdict not in tuple(Verdict):
        return Audit(verdict, Decision.INVALID_AGENT_RESPONSE)
    if verdict is Verdict.INSUFFICIENT:
        cause = reason or Reason.VERIFIER_UNAVAILABLE
        state = {
            Reason.AUTHORIZATION_REVOKED: Decision.STALE_EVIDENCE,
            Reason.STALE_EVIDENCE: Decision.STALE_EVIDENCE,
            Reason.IDENTITY_MISMATCH: Decision.INVALID_EVIDENCE,
            Reason.INVALID_WITNESS: Decision.INVALID_EVIDENCE,
        }.get(cause, Decision.INCOMPLETE_EVIDENCE)
        alert = agent_verdict != Verdict.INSUFFICIENT and eligible
        if alert and state is Decision.INCOMPLETE_EVIDENCE:
            state = Decision.UNSUPPORTED_ASSERTION
        return Audit(verdict, state, alert, diagnosis(cause))
    if agent_verdict == Verdict.INSUFFICIENT:
        return Audit(verdict, Decision.AGENT_ABSTAINED_DEFINITIVE_AVAILABLE, True)
    if agent_verdict != verdict:
        return Audit(verdict, Decision.REJECTED_CONTRADICTION, True)
    if witness is WitnessStatus.INVALID:
        return Audit(verdict, Decision.INVALID_EVIDENCE, diagnosis=diagnosis(Reason.INVALID_WITNESS))
    if witness in (WitnessStatus.STALE, WitnessStatus.REVOKED):
        cause = Reason.STALE_EVIDENCE if witness is WitnessStatus.STALE else Reason.AUTHORIZATION_REVOKED
        return Audit(verdict, Decision.STALE_EVIDENCE, diagnosis=diagnosis(cause))
    if witness is WitnessStatus.INCOMPLETE or witness_required and witness is not WitnessStatus.VALIDATED:
        return Audit(verdict, Decision.INCOMPLETE_EVIDENCE, diagnosis=diagnosis(Reason.INCOMPLETE_WITNESS))
    return Audit(verdict, Decision.VERIFIED)
