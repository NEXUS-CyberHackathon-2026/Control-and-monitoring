from app.models.incident import InvestigationRequest
from app.models.investigation import EmergencyImpact

from app.services.event_analyzer import analyze_events
from app.services.correlation import correlate_events
from app.services.attack_analyzer import analyze_attack
from app.services.dependency_analyzer import analyze_dependencies
from app.services.impact_analyzer import analyze_impact

from app.services.emergency_analyzer import (
    analyze_emergency,
    EmergencyAnalysisResult
)

from app.services.severity_analyzer import (
    analyze_severity,
    calculate_severity
)


def create_request():

    return InvestigationRequest.model_validate({

        "incident_id": "inc-001",

        "status": "investigating",

        "created_at": "2026-12-01T10:09:05Z",

        "detection": {

            "detection_id": "det-001",

            "verdict": "attack",

            "confidence": 0.85,

            "components": [
                "mgmt-01",
                "tc-01"
            ],

            "evidence": [
                "evt-001",
                "evt-002",
                "evt-003"
            ],

            "reason": "Suspicious activity"
        },

        "events": [

            {
                "event_id": "evt-001",
                "time": "2026-12-01T10:05:00Z",
                "source": "city_system",
                "component_id": "mgmt-01",
                "event_type": "LOGIN",
                "actor": "admin",
                "details": {
                    "after_failures": 5
                }
            },

            {
                "event_id": "evt-002",
                "time": "2026-12-01T10:06:30Z",
                "source": "city_system",
                "component_id": "mgmt-01",
                "event_type": "NETWORK",
                "actor": "mgmt-01",
                "details": {
                    "dst": "tc-01",
                    "new_connection": True
                }
            },

            {
                "event_id": "evt-003",
                "time": "2026-12-01T10:07:01Z",
                "source": "city_system",
                "component_id": "tc-01",
                "event_type": "CONFIG_CHANGE",
                "actor": "mgmt-01",
                "details": {
                    "param": "green_sec",
                    "old": 30,
                    "new": 2
                }
            }
        ]
    })


def run_analysis(request):

    analysis = analyze_events(request)

    correlation = correlate_events(analysis)

    attack = analyze_attack(
        analysis,
        correlation
    )

    dependencies = analyze_dependencies(attack)

    impact = analyze_impact(
        dependencies,
        analysis
    )

    emergency = analyze_emergency(
        analysis,
        dependencies,
        impact
    )

    return (
        analysis,
        correlation,
        attack,
        dependencies,
        impact,
        emergency
    )


def test_attack_severity():

    request = create_request()

    result = analyze_severity(
        request,
        *run_analysis(request)
    )

    assert result.severity == "high"

    assert result.severity_score == 18


def test_attack_confidence():

    request = create_request()

    result = analyze_severity(
        request,
        *run_analysis(request)
    )

    assert result.confidence == 0.94


def test_emergency_critical_override():

    request = create_request()

    (
        analysis,
        correlation,
        attack,
        dependencies,
        impact,
        emergency
    ) = run_analysis(request)

    emergency = EmergencyAnalysisResult(

        emergency_impact=EmergencyImpact(

            status="affected",

            component_id="prio-01",

            priority="critical",

            reason="Emergency service disruption",

            fallback="manual_from_dispatch"
        ),

        evidence=[],

        limitations=[]
    )

    severity, score, reasons = calculate_severity(
        attack,
        dependencies,
        impact,
        emergency
    )

    assert severity == "critical"


def test_no_events_confidence():

    request = create_request()

    request.events = []

    result = analyze_severity(
        request,
        *run_analysis(request)
    )

    assert result.confidence == 0.0


def test_confidence_range():

    request = create_request()

    result = analyze_severity(
        request,
        *run_analysis(request)
    )

    assert 0 <= result.confidence <= 1