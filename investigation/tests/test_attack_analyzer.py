from app.models.incident import InvestigationRequest

from app.services.event_analyzer import analyze_events

from app.services.correlation import correlate_events

from app.services.attack_analyzer import analyze_attack


def test_compromised_admin_account():

    request = InvestigationRequest.model_validate({

        "incident_id": "inc-001",
        "status": "investigating",
        "created_at": "2026-12-01T10:09:00Z",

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

    event_analysis = analyze_events(request)

    correlation = correlate_events(event_analysis)

    result = analyze_attack(
        event_analysis,
        correlation
    )

    assert result.attack_type == (
        "compromised_admin_account"
    )

    assert result.entry_point == "mgmt-01"

    assert result.affected_components == ["tc-01"]

    assert result.suspected_components == ["mgmt-01"]

    assert result.evidence == [
        "evt-001",
        "evt-002",
        "evt-003"
    ]