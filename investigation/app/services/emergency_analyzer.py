from pydantic import BaseModel

from app.models.investigation import EmergencyImpact

from app.services.event_analyzer import (
    EventAnalysisResult
)

from app.services.dependency_analyzer import (
    DependencyAnalysisResult
)

from app.services.impact_analyzer import (
    ImpactAnalysisResult
)

from app.utils.assets_loader import load_assets


class EmergencyAnalysisResult(BaseModel):

    emergency_impact: EmergencyImpact

    evidence: list[str]

    limitations: list[str]


def analyze_emergency(
    analysis: EventAnalysisResult,
    dependencies: DependencyAnalysisResult,
    impact: ImpactAnalysisResult
) -> EmergencyAnalysisResult:

    assets = load_assets()

    emergency_id = "prio-01"
    emergency_service = "emergency_priority"

    emergency_asset = assets.get(emergency_id)

    evidence = set()
    limitations = []

    status = "unknown"
    reason = "Insufficient emergency service information"

    fallback = None

    if emergency_asset is None:

        limitations.append(
            "Emergency component not found in assets"
        )

        return EmergencyAnalysisResult(
            emergency_impact=EmergencyImpact(
                status="unknown",
                component_id=emergency_id,
                priority="critical",
                reason=reason,
                fallback=None
            ),
            evidence=[],
            limitations=limitations
        )

    fallback = emergency_asset.fallback

    if fallback and fallback.lower() == "none":
        fallback = None

    related_components = {
        emergency_id,
        *emergency_asset.depends_on
    }

    successful_requests = []
    failed_requests = []

    # Analyze emergency priority requests
    for event in analysis.ordered_events:

        if event.source.lower() != "mda":
            continue

        if event.event_type.upper() != "PRIORITY_REQUEST":
            continue

        intersection = event.details.get(
            "intersection"
        )

        if (
            event.component_id not in related_components
            and intersection not in related_components
        ):
            continue

        result = event.details.get("result")

        if not isinstance(result, str):
            continue

        result = result.lower()

        if result == "granted":

            successful_requests.append(event)
            evidence.add(event.event_id)

        elif result in {"failed", "denied", "timeout"}:

            failed_requests.append(event)
            evidence.add(event.event_id)

    # Check dependency exposure
    exposed = (
        emergency_id in dependencies.affected_components
        or emergency_id in dependencies.at_risk_components
        or emergency_service in impact.at_risk_services
    )

    # Determine emergency service status
    if emergency_service in impact.affected_services:

        status = "affected"

        reason = (
            "Direct emergency service disruption "
            "was reported"
        )

        evidence.update(impact.evidence)

    elif failed_requests:

        status = "at_risk"

        reason = (
            "Emergency priority requests were unsuccessful; "
            "the cause has not been established"
        )

        limitations.append(
            "Unsuccessful requests do not necessarily "
            "indicate a cyber-related service failure"
        )

    elif exposed:

        status = "at_risk"

        reason = (
            "Emergency priority depends on "
            "affected or suspected infrastructure"
        )

        if successful_requests:

            reason += (
                "; successful priority requests were "
                "observed despite the identified risk"
            )

    elif successful_requests:

        status = "unaffected"

        reason = (
            "Successful priority requests observed "
            "with no identified dependency exposure"
        )

        limitations.append(
            "Successful requests do not establish "
            "continuous service availability"
        )

    if not successful_requests and not failed_requests:

        limitations.append(
            "No relevant emergency priority "
            "request results were provided"
        )

    if fallback:

        limitations.append(
            "Emergency fallback is configured "
            "but its readiness is not verified"
        )

    return EmergencyAnalysisResult(

        emergency_impact=EmergencyImpact(

            status=status,

            component_id=emergency_id,

            priority="critical",

            reason=reason,

            fallback=fallback
        ),

        evidence=sorted(evidence),

        limitations=limitations
    )