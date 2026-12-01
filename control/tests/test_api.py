import asyncio
from datetime import datetime, timezone
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from app.clients.contain_client import ContainClient
from app.models.incident import (
    ApprovalAction,
    ApprovalRecord,
    IncidentRecord,
    IncidentSeverity,
)
from app.main import create_app


def create_client() -> TestClient:
    return TestClient(create_app())


def test_health_endpoint() -> None:
    with create_client() as client:
        response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_ingest_and_retrieve_event() -> None:
    with create_client() as client:
        created = client.post(
            "/api/v1/events",
            json={"source": "sensor-1", "payload": {"message": "observed"}},
        )
        assert created.status_code == 201
        event = created.json()

        fetched = client.get(f"/api/v1/events/{event['id']}")

    assert fetched.status_code == 200
    assert fetched.json() == event


def test_websocket_receives_ingested_event() -> None:
    with create_client() as client:
        with client.websocket_connect("/api/v1/ws") as websocket:
            response = client.post(
                "/api/v1/events",
                json={"source": "sensor-1", "payload": {"message": "observed"}},
            )
            notification = websocket.receive_json()

    assert response.status_code == 201
    assert notification["type"] == "event"
    assert notification["incident_id"] is None
    assert notification["data"]["id"] == response.json()["id"]


def test_incident_requires_existing_events_and_approval_is_reviewed_once() -> None:
    with create_client() as client:
        event_response = client.post(
            "/api/v1/events",
            json={"source": "sensor-1", "payload": {"message": "observed"}},
        )
        event_id = event_response.json()["id"]

        incident_response = client.post(
            "/api/v1/incidents",
            json={
                "title": "Suspicious activity",
                "description": "Review the reported activity",
                "severity": "medium",
                "event_ids": [event_id],
            },
        )
        assert incident_response.status_code == 201
        incident_id = incident_response.json()["id"]

        missing_event_incident = client.post(
            "/api/v1/incidents",
            json={
                "title": "Invalid linkage",
                "description": "References an event that does not exist",
                "severity": "low",
                "event_ids": ["00000000-0000-0000-0000-000000000001"],
            },
        )
        assert missing_event_incident.status_code == 404

        approval_response = client.post(
            "/api/v1/approvals",
            json={
                "incident_id": incident_id,
                "action": "contain",
                "reason": "Request review of the proposed response",
            },
        )
        assert approval_response.status_code == 201
        approval_id = approval_response.json()["id"]

        decision_response = client.patch(
            f"/api/v1/approvals/{approval_id}",
            json={"status": "approved", "reviewer": "operator"},
        )
        repeated_decision = client.patch(
            f"/api/v1/approvals/{approval_id}",
            json={"status": "rejected", "reviewer": "operator"},
        )

    assert decision_response.status_code == 200
    assert decision_response.json()["status"] == "approved"
    assert repeated_decision.status_code == 409


def test_containment_client_rejects_pending_approval() -> None:
    incident_id = uuid4()
    incident = IncidentRecord(
        id=incident_id,
        title="Review required",
        description="Response must not run before approval",
        severity=IncidentSeverity.HIGH,
        created_at=datetime.now(timezone.utc),
    )
    approval = ApprovalRecord(
        id=uuid4(),
        incident_id=incident_id,
        action=ApprovalAction.CONTAIN,
        reason="Awaiting an operator",
    )

    with pytest.raises(ValueError, match="approved containment"):
        asyncio.run(ContainClient("http://unused").contain(incident, approval))
