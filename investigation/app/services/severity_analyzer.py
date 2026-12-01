from typing import Literal

from pydantic import BaseModel, Field

from app.models.incident import InvestigationRequest

from app.services.event_analyzer import (
    EventAnalysisResult
)

from app.services.correlation import (
    CorrelationResult
)

from app.services.attack_analyzer import (
    AttackAnalysisResult
)

from app.services.dependency_analyzer import (
    DependencyAnalysisResult
)

from app.services.impact_analyzer import (
    ImpactAnalysisResult
)

from app.services.emergency_analyzer import (
    EmergencyAnalysisResult
)


class SeverityAnalysisResult(BaseModel):

    severity: Literal[
        "low",
        "medium",
        "high",
        "critical"
    ]

    severity_score: int

    confidence: float = Field(ge=0, le=1)

    severity_reasons: list[str]

    confidence_reasons: list[str]

    limitations: list[str]


def calculate_severity(
    attack: AttackAnalysisResult,
    dependencies: DependencyAnalysisResult,
    impact: ImpactAnalysisResult,
    emergency: EmergencyAnalysisResult
):

    score = 0
    reasons = []

    # Directly affected components
    affected_count = len(
        set(dependencies.affected_components)
    )

    if affected_count:

        score += affected_count * 2

        reasons.append(
            f"{affected_count} affected components"
        )

    # Components at risk
    risk_count = len(
        set(dependencies.at_risk_components)
    )

    if risk_count:

        score += risk_count

        reasons.append(
            f"{risk_count} components at risk"
        )

    # Affected services
    affected_services = len(
        set(impact.affected_services)
    )

    if affected_services:

        score += affected_services * 3

        reasons.append(
            f"{affected_services} affected services"
        )

    # Services at risk
    risk_services = len(
        set(impact.at_risk_services)
    )

    if risk_services:

        score += risk_services

        reasons.append(
            f"{risk_services} services at risk"
        )

    # Critical services
    critical_count = len(
        set(impact.critical_services)
    )

    if critical_count:

        score += critical_count * 3

        reasons.append(
            f"{critical_count} exposed critical services"
        )

    # Identified possible entry point
    if attack.entry_point is not None:

        score += 2

        reasons.append(
            "Possible attack entry point identified"
        )

    # Emergency service impact
    emergency_status = (
        emergency.emergency_impact.status
    )

    if emergency_status == "affected":

        score += 6

        reasons.append(
            "Emergency priority service affected"
        )

    elif emergency_status == "at_risk":

        score += 3

        reasons.append(
            "Emergency priority service at risk"
        )

    # Classify severity
    if score >= 20:
        severity = "critical"

    elif score >= 8:
        severity = "high"

    elif score >= 4:
        severity = "medium"

    else:
        severity = "low"

    # Emergency safety overrides
    if emergency_status == "affected":

        severity = "critical"

    elif (
        emergency_status == "at_risk"
        and severity in {"low", "medium"}
    ):

        severity = "high"

    return severity, score, reasons


def calculate_confidence(
    request: InvestigationRequest,
    analysis: EventAnalysisResult,
    correlation: CorrelationResult,
    attack: AttackAnalysisResult
):

    confidence = 0.0

    reasons = []
    limitations = []

    # Detection confidence: up to 0.40
    detection_confidence = (
        request.detection.confidence
    )

    confidence += detection_confidence * 0.40

    reasons.append(
        f"Detection confidence: {detection_confidence}"
    )

    # Detection evidence coverage: up to 0.20
    expected_evidence = set(
        request.detection.evidence
    )

    available_evidence = {
        event.event_id
        for event in analysis.detection_evidence
    }

    if expected_evidence:

        coverage = len(
            expected_evidence & available_evidence
        ) / len(expected_evidence)

        confidence += coverage * 0.20

        reasons.append(
            f"Detection evidence coverage: {coverage:.2f}"
        )

    else:

        limitations.append(
            "Detection did not provide evidence IDs"
        )

    # Investigation evidence: up to 0.20
    event_ids = {
        event.event_id
        for event in analysis.ordered_events
    }

    attack_evidence = (
        set(attack.evidence) & event_ids
    )

    evidence_score = min(
        len(attack_evidence) / 3,
        1.0
    )

    confidence += evidence_score * 0.20

    reasons.append(
        f"Investigation evidence count: "
        f"{len(attack_evidence)}"
    )

    # Correlated attack sequence: up to 0.20
    if (
        attack.attack_type == "compromised_admin_account"
        and attack.entry_point is not None
        and any(
            len(set(chain) & attack_evidence) >= 3
            for chain in correlation.event_chains
        )
    ):

        confidence += 0.20

        reasons.append(
            "Correlated attack sequence identified"
        )

    elif any(
        item.source_event_id in attack_evidence
        and item.target_event_id in attack_evidence
        for item in correlation.correlations
    ):

        confidence += 0.10

        reasons.append(
            "Partial attack evidence correlation identified"
        )

    else:

        limitations.append(
            "No supporting attack event correlation"
        )

    # Limit confidence when evidence is insufficient
    if not analysis.ordered_events:

        confidence = 0.0

        limitations.append(
            "Confidence cannot be established without events"
        )

    elif not attack_evidence:

        confidence = min(confidence, 0.40)

        limitations.append(
            "No investigation evidence supporting "
            "the attack classification"
        )

    elif attack.attack_type == "unknown":

        confidence = min(confidence, 0.50)

        limitations.append(
            "Attack type could not be established"
        )

    confidence = round(
        min(max(confidence, 0.0), 1.0),
        2
    )

    limitations.append(
        "Confidence is a heuristic score, "
        "not a calibrated probability"
    )

    return confidence, reasons, limitations


def analyze_severity(
    request: InvestigationRequest,
    analysis: EventAnalysisResult,
    correlation: CorrelationResult,
    attack: AttackAnalysisResult,
    dependencies: DependencyAnalysisResult,
    impact: ImpactAnalysisResult,
    emergency: EmergencyAnalysisResult
) -> SeverityAnalysisResult:

    severity, score, severity_reasons = (
        calculate_severity(
            attack,
            dependencies,
            impact,
            emergency
        )
    )

    confidence, confidence_reasons, limitations = (
        calculate_confidence(
            request,
            analysis,
            correlation,
            attack
        )
    )

    return SeverityAnalysisResult(

        severity=severity,

        severity_score=score,

        confidence=confidence,

        severity_reasons=severity_reasons,

        confidence_reasons=confidence_reasons,

        limitations=limitations
    )