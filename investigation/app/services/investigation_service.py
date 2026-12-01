from time import perf_counter
import logging

from app.models.incident import InvestigationRequest
from app.models.investigation import InvestigationReport

from app.services.event_analyzer import analyze_events
from app.services.correlation import correlate_events
from app.services.attack_analyzer import analyze_attack
from app.services.dependency_analyzer import analyze_dependencies
from app.services.impact_analyzer import analyze_impact
from app.services.emergency_analyzer import analyze_emergency
from app.services.severity_analyzer import analyze_severity
from app.services.timeline_builder import build_timeline
from app.services.report_builder import build_report


logger = logging.getLogger(__name__)


def run_investigation(
    request: InvestigationRequest
) -> InvestigationReport:

    start_time = perf_counter()

    logger.info(
        "Starting investigation: %s",
        request.incident_id
    )

    # 1. Event analysis

    analysis = analyze_events(request)

    # 2. Event correlation

    correlation = correlate_events(analysis)

    # 3. Attack analysis

    attack = analyze_attack(
        analysis,
        correlation
    )

    # 4. Dependency analysis

    dependencies = analyze_dependencies(
        attack
    )

    # 5. Service impact analysis

    impact = analyze_impact(
        dependencies,
        analysis
    )

    # 6. Emergency analysis

    emergency = analyze_emergency(
        analysis,
        dependencies,
        impact
    )

    # 7. Severity and confidence

    severity = analyze_severity(
        request,
        analysis,
        correlation,
        attack,
        dependencies,
        impact,
        emergency
    )

    # 8. Timeline

    timeline = build_timeline(
        analysis
    )

    # 9. Final investigation report

    report = build_report(
        request,
        analysis,
        correlation,
        attack,
        dependencies,
        impact,
        emergency,
        severity,
        timeline
    )

    duration_ms = (
        perf_counter() - start_time
    ) * 1000

    logger.info(
        "Investigation completed: %s | "
        "Severity: %s | Confidence: %.2f | "
        "Duration: %.2f ms",
        report.incident_id,
        report.severity,
        report.confidence,
        duration_ms
    )

    return report