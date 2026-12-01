from app.config import CRITICAL_SERVICES

from app.models.incident import InvestigationRequest

from app.models.investigation import (
    InvestigationReport,
    TimelineEvent
)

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

from app.services.severity_analyzer import (
    SeverityAnalysisResult
)


def build_summary(
    attack_type: str,
    entry_point: str | None,
    severity: str,
    confidence: float,
    affected_components: list[str],
    at_risk_components: list[str],
    affected_services: list[str],
    at_risk_services: list[str],
    emergency_status: str
) -> str:

    entry = entry_point or "unknown"

    affected = ", ".join(
        affected_components
    ) or "none identified"

    at_risk = ", ".join(
        at_risk_components
    ) or "none identified"

    services = ", ".join(
        affected_services
    ) or "none confirmed"

    risk_services = ", ".join(
        at_risk_services
    ) or "none identified"

    return (
        f"Investigation identified a suspected "
        f"{attack_type.replace('_', ' ')} incident. "
        f"Possible entry point: {entry}. "
        f"Severity: {severity}. "
        f"Heuristic confidence: {confidence:.2f}. "
        f"Affected components: {affected}. "
        f"Components at risk: {at_risk}. "
        f"Affected services: {services}. "
        f"Services at risk: {risk_services}. "
        f"Emergency priority status: "
        f"{emergency_status}."
    )


def build_report(
    request: InvestigationRequest,
    analysis: EventAnalysisResult,
    correlation: CorrelationResult,
    attack: AttackAnalysisResult,
    dependencies: DependencyAnalysisResult,
    impact: ImpactAnalysisResult,
    emergency: EmergencyAnalysisResult,
    severity: SeverityAnalysisResult,
    timeline: list[TimelineEvent]
) -> InvestigationReport:

    # 1. Component impact

    affected_components = set(
        dependencies.affected_components
    )

    at_risk_components = set(
        dependencies.at_risk_components
    )

    at_risk_components -= affected_components

    # 2. Service impact

    affected_services = set(
        impact.affected_services
    )

    at_risk_services = set(
        impact.at_risk_services
    )

    # 3. Emergency service consistency

    emergency_impact = emergency.emergency_impact

    emergency_service = "emergency_priority"

    if emergency_impact.status == "affected":

        affected_services.add(
            emergency_service
        )

    elif emergency_impact.status == "at_risk":

        at_risk_services.add(
            emergency_service
        )

    at_risk_services -= affected_services

    # 4. Critical services

    critical_services = (

        affected_services | at_risk_services

    ) & CRITICAL_SERVICES

    # 5. Available fallbacks

    available_fallbacks = dict(
        impact.available_fallbacks
    )

    if (
        emergency_impact.status in {
            "affected",
            "at_risk"
        }
        and emergency_impact.fallback
    ):

        available_fallbacks[
            emergency_impact.component_id
        ] = emergency_impact.fallback

    # 6. Collect evidence

    evidence_ids = set()

    evidence_ids.update(
        event.event_id
        for event in analysis.detection_evidence
    )

    evidence_ids.update(
        attack.evidence
    )

    evidence_ids.update(
        impact.evidence
    )

    evidence_ids.update(
        emergency.evidence
    )

    # Keep only evidence that actually exists

    evidence = [

        event.event_id

        for event in analysis.ordered_events

        if event.event_id in evidence_ids
    ]

    # 7. Collect limitations

    limitations = list(dict.fromkeys([

        *analysis.limitations,

        *correlation.limitations,

        *attack.limitations,

        *dependencies.limitations,

        *impact.limitations,

        *emergency.limitations,

        *severity.limitations
    ]))

    # 8. Sort output for consistent results

    affected_components = sorted(
        affected_components
    )

    at_risk_components = sorted(
        at_risk_components
    )

    affected_services = sorted(
        affected_services
    )

    at_risk_services = sorted(
        at_risk_services
    )

    critical_services = sorted(
        critical_services
    )

    # 9. Build human-readable summary

    summary = build_summary(

        attack_type=attack.attack_type,

        entry_point=attack.entry_point,

        severity=severity.severity,

        confidence=severity.confidence,

        affected_components=affected_components,

        at_risk_components=at_risk_components,

        affected_services=affected_services,

        at_risk_services=at_risk_services,

        emergency_status=emergency_impact.status
    )

    # 10. Build final report

    return InvestigationReport(

        incident_id=request.incident_id,

        attack_type=attack.attack_type,

        entry_point=attack.entry_point,

        severity=severity.severity,

        confidence=severity.confidence,

        affected_components=affected_components,

        at_risk_components=at_risk_components,

        affected_services=affected_services,

        at_risk_services=at_risk_services,

        critical_services=critical_services,

        emergency_impact=emergency_impact,

        available_fallbacks=available_fallbacks,

        dependency_impact=dependencies.dependency_impact,

        evidence=evidence,

        timeline=timeline,

        limitations=limitations,

        summary=summary
    )