from app.models.incident import Event

from app.services.event_analyzer import (
    EventAnalysisResult
)

from app.services.dependency_analyzer import (
    DependencyAnalysisResult
)

from app.services.impact_analyzer import (
    analyze_impact
)


def create_dependencies():

    return DependencyAnalysisResult(

        affected_components=["tc-01"],

        at_risk_components=[
            "mgmt-01",
            "cam-01",
            "vms-01",
            "prio-01"
        ],

        dependency_impact=[],

        limitations=[]
    )


def create_analysis(events=None):

    return EventAnalysisResult(

        ordered_events=events or [],

        suspicious_events=[],

        detection_evidence=[],

        events_by_component={},

        events_by_source={},

        unknown_components=[],

        limitations=[]
    )


def test_services_at_risk():

    result = analyze_impact(
        create_dependencies(),
        create_analysis()
    )

    assert result.affected_services == []

    assert result.at_risk_services == [
        "emergency_priority",
        "road_info",
        "traffic_flow",
        "video_monitoring"
    ]

    assert result.critical_services == [
        "emergency_priority"
    ]

    assert "parking" not in result.at_risk_services


def test_available_fallbacks():

    result = analyze_impact(
        create_dependencies(),
        create_analysis()
    )

    assert result.available_fallbacks == {
        "tc-01": "local_fixed_plan",
        "vms-01": "blank",
        "prio-01": "manual_from_dispatch"
    }

    assert "cam-01" not in (
        result.available_fallbacks
    )


def test_confirmed_service_impact():

    event = Event.model_validate({

        "event_id": "evt-004",

        "time": "2026-12-01T10:08:00Z",

        "source": "city_system",

        "component_id": "tc-01",

        "event_type": "SERVICE_STATUS",

        "actor": None,

        "details": {
            "service": "traffic_flow",
            "status": "degraded"
        }
    })

    result = analyze_impact(
        create_dependencies(),
        create_analysis([event])
    )

    assert result.affected_services == [
        "traffic_flow"
    ]

    assert "traffic_flow" not in (
        result.at_risk_services
    )

    assert result.evidence == ["evt-004"]


def test_no_affected_components():

    dependencies = DependencyAnalysisResult(

        affected_components=[],

        at_risk_components=[],

        dependency_impact=[],

        limitations=[]
    )

    result = analyze_impact(
        dependencies,
        create_analysis()
    )

    assert result.affected_services == []

    assert result.at_risk_services == []

    assert result.critical_services == []

    assert result.available_fallbacks == {}