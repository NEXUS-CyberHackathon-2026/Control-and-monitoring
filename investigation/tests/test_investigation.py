from fastapi.testclient import TestClient

from app.main import app
from test_severity import create_request


def test_health_endpoint():

    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["loaded_components"] == 6


def test_investigation_endpoint():

    request = create_request()

    with TestClient(app) as client:
        response = client.post(
            "/investigate",
            json=request.model_dump(mode="json")
        )

    assert response.status_code == 200

    data = response.json()

    assert data["incident_id"] == "inc-001"
    assert data["attack_type"] == "compromised_admin_account"
    assert data["entry_point"] == "mgmt-01"
    assert data["severity"] == "high"
    assert data["confidence"] == 0.94

    assert data["affected_components"] == ["tc-01"]
    assert len(data["at_risk_components"]) == 4
    assert data["emergency_impact"]["status"] == "at_risk"
    assert len(data["timeline"]) == 3
    assert len(data) == 17


def test_invalid_request():

    with TestClient(app) as client:
        response = client.post(
            "/investigate",
            json={}
        )

    assert response.status_code == 422


def test_empty_events():

    request = create_request()
    request.events = []

    with TestClient(app) as client:
        response = client.post(
            "/investigate",
            json=request.model_dump(mode="json")
        )

    assert response.status_code == 200

    data = response.json()

    assert data["confidence"] == 0.0
    assert data["attack_type"] == "unknown"
    assert data["timeline"] == []
    assert data["limitations"]


def test_internal_error(monkeypatch):

    def failing_investigation(request):
        raise RuntimeError("Simulated failure")

    monkeypatch.setattr(
        "app.api.investigation_routes.run_investigation",
        failing_investigation
    )

    request = create_request()

    with TestClient(app) as client:
        response = client.post(
            "/investigate",
            json=request.model_dump(mode="json")
        )

    assert response.status_code == 500
    assert response.json()["detail"] == "Investigation failed"