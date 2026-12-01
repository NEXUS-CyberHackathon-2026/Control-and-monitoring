from app.models.incident import InvestigationRequest

from app.services.event_analyzer import analyze_events

from app.services.correlation import correlate_events


def test_attack_correlation():

    request = InvestigationRequest.model_validate({

        "incident_id": "inc-001",
        "status": "investigating",
        "created_at": "2026-12-01T10:09:00Z",

        "detection": {
            "detection_id": "det-001",
            "verdict": "attack",
            "confidence": 0.85,
            "components": ["mgmt-01", "tc-01"],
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

    analysis = analyze_events(request)

    result = correlate_events(analysis)

    assert len(result.correlations) == 3

    assert len(result.event_chains) == 1

    assert result.event_chains[0] == [
        "evt-001",
        "evt-002",
        "evt-003"
    ]

    assert result.related_components == [
        "mgmt-01",
        "tc-01"
    ]

    assert result.limitations == []