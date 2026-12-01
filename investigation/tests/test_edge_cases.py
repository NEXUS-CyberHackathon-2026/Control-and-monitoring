from datetime import timedelta
from time import perf_counter

from app.models.incident import Event

from app.services.investigation_service import (
    run_investigation
)

from test_severity import create_request


# 1. Duplicate events

def test_duplicate_events():

    request = create_request()

    request.events.append(
        request.events[0].model_copy(deep=True)
    )

    report = run_investigation(request)

    assert len(report.timeline) == 3
    assert len(report.evidence) == 3

    assert report.confidence == 0.94


# 2. Events in reverse order

def test_reversed_events():

    request = create_request()

    request.events.reverse()

    report = run_investigation(request)

    assert report.attack_type == (
        "compromised_admin_account"
    )

    assert [
        item.event_id for item in report.timeline
    ] == [
        "evt-001",
        "evt-002",
        "evt-003"
    ]


# 3. Missing evidence

def test_missing_evidence():

    request = create_request()

    request.events.pop()

    report = run_investigation(request)

    assert report.confidence < 0.94

    assert any(
        "Missing detection evidence" in item
        for item in report.limitations
    )

    assert report.attack_type != (
        "compromised_admin_account"
    )


# 4. Unknown component

def test_unknown_component():

    request = create_request()

    request.events.append(

        Event(
            event_id="evt-004",
            time="2026-12-01T10:08:00Z",
            source="city_system",
            component_id="unknown-999",
            event_type="CONFIG_CHANGE",
            actor="unknown",
            details={
                "param": "mode",
                "old": 1,
                "new": 2
            }
        )
    )

    report = run_investigation(request)

    assert "unknown-999" not in (
        report.affected_components
    )

    assert any(
        "Unknown component: unknown-999" in item
        for item in report.limitations
    )


# 5. External event without component mapping

def test_unmapped_external_event():

    request = create_request()

    request.events.append(

        Event(
            event_id="evt-004",
            time="2026-12-01T10:08:00Z",
            source="waze",
            component_id=None,
            event_type="TRAFFIC_ALERT",
            actor=None,
            details={
                "alert_type": "JAM",
                "level": 4
            }
        )
    )

    report = run_investigation(request)

    assert len(report.timeline) == 4

    assert any(
        "Unmapped component" in item
        for item in report.limitations
    )


# 6. Conflicting events

def test_conflicting_events():

    request = create_request()

    conflicting_event = (
        request.events[2].model_copy(deep=True)
    )

    conflicting_event.details["new"] = 99

    request.events.append(conflicting_event)

    report = run_investigation(request)

    assert len(report.timeline) == 3

    assert any(
        "Conflicting event" in item
        for item in report.limitations
    )


# 7. Independent component

def test_independent_component_not_affected():

    request = create_request()

    report = run_investigation(request)

    assert "pk-01" not in (
        report.affected_components
    )

    assert "pk-01" not in (
        report.at_risk_components
    )

    assert "parking" not in (
        report.affected_services
    )

    assert "parking" not in (
        report.at_risk_services
    )


# 8. Confirmed emergency disruption

def test_emergency_critical():

    request = create_request()

    request.events.append(

        Event(
            event_id="evt-004",
            time="2026-12-01T10:08:00Z",
            source="city_system",
            component_id="prio-01",
            event_type="SERVICE_STATUS",
            actor=None,
            details={
                "service": "emergency_priority",
                "status": "down"
            }
        )
    )

    report = run_investigation(request)

    assert report.severity == "critical"

    assert report.emergency_impact.status == (
        "affected"
    )

    assert "emergency_priority" in (
        report.affected_services
    )

    assert "emergency_priority" not in (
        report.at_risk_services
    )


# 9. Deterministic results

def test_consistent_investigation():

    request = create_request()

    first_report = run_investigation(request)

    second_report = run_investigation(request)

    assert first_report.model_dump() == (
        second_report.model_dump()
    )


# 10. Performance with 1000 events

def test_investigation_performance():

    request = create_request()

    base_time = request.events[0].time

    for i in range(997):

        request.events.append(

            Event(
                event_id=f"normal-{i}",
                time=base_time + timedelta(seconds=i),
                source="city_system",
                component_id="pk-01",
                event_type="HEALTH",
                actor=None,
                details={
                    "status": "ok"
                }
            )
        )

    start = perf_counter()

    report = run_investigation(request)

    duration = perf_counter() - start

    print(
        f"\nInvestigation of 1000 events: "
        f"{duration:.4f} seconds"
    )

    assert len(report.timeline) == 1000

    assert report.attack_type == (
        "compromised_admin_account"
    )

    assert report.confidence == 0.94

    assert duration < 2.0