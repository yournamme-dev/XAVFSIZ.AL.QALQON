from app.schemas.scan import Evidence, EvidenceStatus, RiskAssessment, RiskLevel


RISK_STATUSES = {EvidenceStatus.warning, EvidenceStatus.danger}


def assess_risk(evidence: list[Evidence]) -> RiskAssessment:
    risky = [item for item in evidence if item.status in RISK_STATUSES]
    score = min(100, sum(item.weight for item in risky))

    if score < 25:
        level = RiskLevel.low
    elif score < 55:
        level = RiskLevel.medium
    elif score < 80:
        level = RiskLevel.high
    else:
        level = RiskLevel.critical

    reasons = [item.label for item in risky]
    observed = sum(item.status != EvidenceStatus.unknown for item in evidence)
    # Local-only heuristics intentionally cap confidence below a definitive verdict.
    confidence = min(90, 42 + observed * 6)
    return RiskAssessment(score=score, level=level, confidence=confidence, reasons=reasons)
