from app.models.incident import Event

from app.services.event_analyzer import (
    EventAnalysisResult
)

from app.services.timeline_builder import (
    build_timeline,
    describe_event
)


def create_event(
    event_id,
    time,
    event_type,
    component_id,
    details,
    actor=None,
    source="city_system"
):

    return Event(

        event_id=event_id,

        time=time,

        source=source,

        component_id=component_id,

        event_type=event_type,

        actor=actor,

        details=details
    )


def create_analysis(events):

    return EventAnalysisResult(

        ordered_events=events,

        suspicious_events=[],

        detection_evidence=[],

        events_by_component={},

        events_by_source={},

        unknown_components=[],

        limitations=[]
    )


def test_timeline_order():

    first = create_event(

        "evt-001",
        "2026-12-01T10:05:00Z",
        "LOGIN",
        "mgmt-01",
        {"after_failures": 5},
        "admin"
    )

    second = create_event(

        "evt-002",
        "2026-12-01T10:06:30Z",
        "NETWORK",
        "mgmt-01",
        {
            "dst": "tc-01",
            "new_connection": True
        },
        "mgmt-01"
    )

    analysis = create_analysis(
        [second, first]
    )

    timeline = build_timeline(analysis)

    assert [
        item.event_id for item in timeline
    ] == ["evt-001", "evt-002"]


def test_configuration_description():

    event = create_event(

        "evt-003",
        "2026-12-01T10:07:01Z",
        "CONFIG_CHANGE",
        "tc-01",
        {
            "param": "green_sec",
            "old": 30,
            "new": 2
        },
        "mgmt-01"
    )

    description = describe_event(event)

    assert "tc-01" in description

    assert "green_sec" in description

    assert "30" in description

    assert "2" in description

    assert "mgmt-01" in description


def test_emergency_description():

    event = create_event(

        "evt-004",
        "2026-12-01T10:08:00Z",
        "PRIORITY_REQUEST",
        "tc-01",
        {
            "intersection": "tc-01",
            "result": "granted"
        },
        source="mda"
    )

    description = describe_event(event)

    assert "Emergency priority request" in description

    assert "granted" in description

    assert "tc-01" in description


def test_unknown_component():

    event = create_event(

        "evt-005",
        "2026-12-01T10:09:00Z",
        "TRAFFIC_ALERT",
        None,
        {},
        source="waze"
    )

    description = describe_event(event)

    assert "unknown component" in description


def test_empty_timeline():

    analysis = create_analysis([])

    timeline = build_timeline(analysis)

    assert timeline == []


def test_unknown_event_type():

    event = create_event(

        "evt-006",
        "2026-12-01T10:10:00Z",
        "CUSTOM_EVENT",
        "tc-01",
        {}
    )

    description = describe_event(event)

    assert "CUSTOM_EVENT" in description

    assert "tc-01" in description