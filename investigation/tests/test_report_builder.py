from app.models.investigation import InvestigationReport

from app.services.severity_analyzer import (
    analyze_severity
)

from app.services.timeline_builder import (
    build_timeline
)

from app.services.report_builder import (
    build_report
)

from test_severity import (
    create_request,
    run_analysis
)


def create_report(request=None):

    if request is None:

        request = create_request()

    (
        analysis,
        correlation,
        attack,
        dependencies,
        impact,
        emergency
    ) = run_analysis(request)

    severity = analyze_severity(

        request,

        analysis,

        correlation,

        attack,

        dependencies,

        impact,

        emergency
    )

    timeline = build_timeline(analysis)

    return build_report(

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


def test_report_type():

    report = create_report()

    assert isinstance(
        report,
        InvestigationReport
    )


def test_report_incident_id():

    report = create_report()

    assert report.incident_id == "inc-001"


def test_report_attack_information():

    report = create_report()

    assert report.attack_type == (
        "compromised_admin_account"
    )

    assert report.entry_point == "mgmt-01"

    assert report.severity == "high"

    assert report.confidence == 0.94


def test_no_component_overlap():

    report = create_report()

    affected = set(
        report.affected_components
    )

    at_risk = set(
        report.at_risk_components
    )

    assert not affected & at_risk


def test_no_service_overlap():

    report = create_report()

    affected = set(
        report.affected_services
    )

    at_risk = set(
        report.at_risk_services
    )

    assert not affected & at_risk


def test_evidence_no_duplicates():

    report = create_report()

    assert report.evidence == [

        "evt-001",

        "evt-002",

        "evt-003"
    ]


def test_emergency_information():

    report = create_report()

    assert report.emergency_impact.status == (
        "at_risk"
    )

    assert "emergency_priority" in (
        report.critical_services
    )

    assert report.available_fallbacks[
        "prio-01"
    ] == "manual_from_dispatch"


def test_report_timeline():

    report = create_report()

    assert len(report.timeline) == 3

    assert report.timeline[0].event_id == (
        "evt-001"
    )

    assert report.timeline[-1].event_id == (
        "evt-003"
    )


def test_report_summary():

    report = create_report()

    assert "mgmt-01" in report.summary

    assert "high" in report.summary

    assert "0.94" in report.summary


def test_report_serialization():

    report = create_report()

    data = report.model_dump(mode="json")

    assert data["incident_id"] == "inc-001"

    assert isinstance(
        data["timeline"],
        list
    )

    assert isinstance(
        data["timeline"][0]["time"],
        str
    )

    assert len(data) == 17


def test_empty_events_report():

    request = create_request()

    request.events = []

    report = create_report(request)

    assert report.confidence == 0.0

    assert report.attack_type == "unknown"

    assert report.entry_point is None

    assert report.evidence == []

    assert report.timeline == []

    assert report.limitations