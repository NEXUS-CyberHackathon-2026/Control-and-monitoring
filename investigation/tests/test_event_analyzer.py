from app.models.incident import InvestigationRequest
from app.services.event_analyzer import analyze_events


def test_event_analysis():

    request = InvestigationRequest.model_validate({
        "incident_id": "inc-001",
        "status": "investigating",
        "created_at": "2026-12-01T10:09:00Z",

        "detection": {
            "detection_id": "det-001",
            "verdict": "attack",
            "confidence": 0.85,
            "components": ["mgmt-01", "tc-01"],
            "evidence": ["evt-001", "evt-002"],
            "reason": "Suspicious activity"
        },

        "events": [
            {
                "event_id": "evt-002",
                "time": "2026-12-01T10:07:00Z",
                "source": "city_system",
                "component_id": "tc-01",
                "event_type": "CONFIG_CHANGE",
                "actor": "mgmt-01",
                "details": {
                    "param": "green_sec",
                    "old": 30,
                    "new": 2
                }
            },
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
            }
        ]
    })

    result = analyze_events(request)

    assert len(result.ordered_events) == 2

    assert result.ordered_events[0].event_id == "evt-001"

    assert result.ordered_events[1].event_id == "evt-002"

    assert len(result.suspicious_events) == 2

    assert len(result.detection_evidence) == 2

    assert "mgmt-01" in result.events_by_component

    assert "tc-01" in result.events_by_component

    assert result.unknown_components == []

    assert result.limitations == []