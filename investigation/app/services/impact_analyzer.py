from pydantic import BaseModel

from app.config import CRITICAL_SERVICES

from app.utils.assets_loader import load_assets

from app.services.event_analyzer import (
    EventAnalysisResult
)

from app.services.dependency_analyzer import (
    DependencyAnalysisResult
)


class ImpactAnalysisResult(BaseModel):

    affected_services: list[str]

    at_risk_services: list[str]

    critical_services: list[str]

    available_fallbacks: dict[str, str]

    evidence: list[str]

    limitations: list[str]


def analyze_impact(
    dependencies: DependencyAnalysisResult,
    analysis: EventAnalysisResult
) -> ImpactAnalysisResult:

    assets = load_assets()

    affected_services = set()
    at_risk_services = set()

    available_fallbacks = {}

    evidence = set()
    limitations = []

    relevant_components = (
        set(dependencies.affected_components)
        | set(dependencies.at_risk_components)
    )

    # Identify services exposed to risk
    for component_id in sorted(relevant_components):

        asset = assets.get(component_id)

        if asset is None:

            limitations.append(
                f"Unknown component: {component_id}"
            )

            continue

        at_risk_services.update(asset.services)

        # Identify configured fallback mechanisms
        if (
            asset.fallback
            and asset.fallback.lower() != "none"
        ):

            available_fallbacks[component_id] = (
                asset.fallback
            )

    # Identify explicit service impact evidence
    for event in analysis.ordered_events:

        if event.event_type.upper() != "SERVICE_STATUS":
            continue

        asset = assets.get(event.component_id)

        if asset is None:
            continue

        if event.component_id not in relevant_components:
            continue

        service = event.details.get("service")
        status = event.details.get("status")

        if not isinstance(service, str):
            continue

        if not isinstance(status, str):
            continue

        if service not in asset.services:
            continue

        if status.lower() in {
            "degraded",
            "unavailable",
            "down"
        }:

            affected_services.add(service)

            evidence.add(event.event_id)

    # Keep service categories separate
    at_risk_services -= affected_services

    # Identify exposed critical services
    critical_services = (
        affected_services | at_risk_services
    ) & CRITICAL_SERVICES

    if relevant_components and not affected_services:

        limitations.append(
            "No direct evidence of service "
            "disruption was provided"
        )

    if available_fallbacks:

        limitations.append(
            "Configured fallbacks were identified "
            "but their operational readiness "
            "has not been verified"
        )

    return ImpactAnalysisResult(

        affected_services=sorted(
            affected_services
        ),

        at_risk_services=sorted(
            at_risk_services
        ),

        critical_services=sorted(
            critical_services
        ),

        available_fallbacks=available_fallbacks,

        evidence=sorted(evidence),

        limitations=limitations
    )