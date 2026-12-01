from app.models.incident import Event

from app.services.event_analyzer import (
    EventAnalysisResult
)

from app.services.dependency_analyzer import (
    DependencyAnalysisResult
)

from app.services.impact_analyzer import (
    ImpactAnalysisResult
)

from app.services.emergency_analyzer import (
    analyze_emergency
)


def create_analysis(result=None):

    events = []

    if result is not None:

        events.append(
            Event.model_validate({

                "event_id": "evt-mda-001",

                "time": "2026-12-01T10:08:20Z",

                "source": "mda",

                "component_id": "tc-01",

                "event_type": "PRIORITY_REQUEST",

                "actor": None,

                "details": {
                    "ambulance_id": "amb-12",
                    "intersection": "tc-01",
                    "request": "priority",
                    "result": result
                }
            })
        )

    return EventAnalysisResult(

        ordered_events=events,

        suspicious_events=[],

        detection_evidence=[],

        events_by_component={},

        events_by_source={},

        unknown_components=[],

        limitations=[]
    )


def create_dependencies(at_risk=False):

    return DependencyAnalysisResult(

        affected_components=(
            ["tc-01"] if at_risk else []
        ),

        at_risk_components=(
            ["prio-01"] if at_risk else []
        ),

        dependency_impact=[],

        limitations=[]
    )


def create_impact(
    affected=False,
    at_risk=False
):

    return ImpactAnalysisResult(

        affected_services=(
            ["emergency_priority"]
            if affected else []
        ),

        at_risk_services=(
            ["emergency_priority"]
            if at_risk and not affected else []
        ),

        critical_services=(
            ["emergency_priority"]
            if affected or at_risk else []
        ),

        available_fallbacks={},

        evidence=[],

        limitations=[]
    )


def test_emergency_at_risk():

    result = analyze_emergency(
        create_analysis(),
        create_dependencies(at_risk=True),
        create_impact(at_risk=True)
    )

    assert result.emergency_impact.status == "at_risk"

    assert result.emergency_impact.fallback == (
        "manual_from_dispatch"
    )


def test_successful_priority_with_risk():

    result = analyze_emergency(
        create_analysis("granted"),
        create_dependencies(at_risk=True),
        create_impact(at_risk=True)
    )

    assert result.emergency_impact.status == "at_risk"

    assert result.evidence == ["evt-mda-001"]


def test_failed_priority():

    result = analyze_emergency(
        create_analysis("failed"),
        create_dependencies(),
        create_impact()
    )

    assert result.emergency_impact.status == "at_risk"


def test_confirmed_emergency_impact():

    result = analyze_emergency(
        create_analysis(),
        create_dependencies(at_risk=True),
        create_impact(affected=True)
    )

    assert result.emergency_impact.status == "affected"


def test_successful_priority_without_risk():

    result = analyze_emergency(
        create_analysis("granted"),
        create_dependencies(),
        create_impact()
    )

    assert result.emergency_impact.status == "unaffected"


def test_unknown_emergency_status():

    result = analyze_emergency(
        create_analysis(),
        create_dependencies(),
        create_impact()
    )

    assert result.emergency_impact.status == "unknown"