from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.clients.factory import ServiceClients
from app.config import Settings
from app.main import create_app


class FakeParser:
    def __init__(self) -> None:
        self.event_number = 0

    async def parse(self, raw_record: dict) -> dict:
        self.event_number += 1
        return {
            "event_id": f"evt-{self.event_number:03d}",
            "time": raw_record["received_at"],
            "source": raw_record["source"],
            "component_id": "tc-01",
            "event_type": "CONFIG_CHANGE",
            "actor": "mgmt-01",
            "details": raw_record["raw"] if isinstance(raw_record["raw"], dict) else {},
        }


class FakeDetector:
    def __init__(self, verdict: str) -> None:
        self.verdict = verdict
        self.requests = []

    async def detect(self, request: dict) -> dict:
        self.requests.append(request)
        return {
            "detection_id": "det-001",
            "verdict": self.verdict,
            "confidence": 0.9,
            "components": ["mgmt-01", "tc-01"],
            "evidence": [event["event_id"] for event in request["events"]],
            "reason": "Synthetic test finding",
        }


class FakeInvestigator:
    def __init__(self) -> None:
        self.calls = []

    async def investigate(self, incident: dict) -> dict:
        self.calls.append(incident)
        return {
            "incident_id": incident["incident_id"],
            "attack_type": "compromised_admin_account",
            "entry_point": "mgmt-01",
            "affected_components": ["tc-01", "vms-01"],
            "affected_services": ["traffic_flow", "road_info"],
            "severity": "high",
            "timeline": [
                {
                    "time": incident["events"][0]["time"],
                    "event_id": incident["events"][0]["event_id"],
                    "what": "Configuration changed",
                }
            ],
            "summary": "Synthetic investigation result",
        }


class FakeContainment:
    async def recommend(self, investigation) -> dict:
        return {
            "incident_id": investigation.incident_id,
            "options": [
                {
                    "option_id": "opt-1",
                    "action": "isolate",
                    "target": "mgmt-01",
                    "stops_threat": "full",
                    "service_impact": [],
                    "risk": "low",
                    "recommended": True,
                    "reason": "Isolate the simulated management host",
                }
            ],
        }


class FakeGenerator:
    def __init__(self) -> None:
        self.calls = []
        self.applied = True

    async def apply_action(self, action) -> dict:
        self.calls.append(action)
        return {
            "action_id": action.action_id,
            "applied": self.applied,
            "target": action.target,
            "new_status": "isolated",
        }


class FakeRecovery:
    def __init__(self) -> None:
        self.calls = []

    async def assess(self, request) -> dict:
        self.calls.append(request)
        return {
            "incident_id": request.incident_id,
            "overall": "resolved",
            "progress_pct": 100,
            "services": [
                {
                    "service": service,
                    "status": "ok",
                    "priority": priority,
                    "next_step": "Verify service health",
                }
                for priority, service in enumerate(
                    ["emergency_priority", "traffic_flow", "road_info"],
                    start=1,
                )
            ],
        }


class FakeServiceClients:
    def __init__(self, verdict: str) -> None:
        self.parser = FakeParser()
        self.detect = FakeDetector(verdict)
        self.investigate = FakeInvestigator()
        self.contain = FakeContainment()
        self.generator = FakeGenerator()
        self.recover = FakeRecovery()


def build_test_client(verdict: str):
    clients = FakeServiceClients(verdict)
    settings = Settings(
        assets_file=str(Path(__file__).parents[1] / "assets.json"),
        recovery_attempt_limit=2,
        investigate_settle_seconds=0,  # בבדיקה יש שינוי אחד בלבד, אין למה לחכות
    )
    return TestClient(create_app(clients=clients, settings=settings)), clients


def make_raw_record() -> dict:
    return {
        "source": "city_system",
        "received_at": datetime.now(timezone.utc).isoformat(),
        "raw": "CONFIG_CHANGE actor=mgmt-01",
    }


def test_attack_flow_publishes_options_and_runs_only_after_approval() -> None:
    client, services = build_test_client("attack")
    with client:
        with client.websocket_connect("/ws") as websocket:
            for _ in range(6):
                assert websocket.receive_json()["type"] == "component_status"

            ingest_response = client.post("/ingest", json=make_raw_record())
            initial_messages = [websocket.receive_json() for _ in range(8)]

            assert ingest_response.status_code == 200
            assert ingest_response.json() == {"status": "ok"}
            assert [message["type"] for message in initial_messages] == [
                "event",
                "component_status",
                "detection",
                "incident",
                "incident",
                "investigation",
                "incident",
                "options",
            ]
            assert services.generator.calls == []

            approval_response = client.post(
                "/approve",
                json={
                    "incident_id": "inc-000001",
                    "option_id": "opt-1",
                    "approved_by": "operator",
                },
            )
            assert approval_response.status_code == 200
            assert approval_response.json()["approved_by"] == "operator"
            assert services.generator.calls[0].mode == "approval"
            assert services.recover.calls[0].applied_actions[0].approved_by == "operator"
            action_messages = [websocket.receive_json() for _ in range(8)]

        incident_response = client.get("/incidents/inc-000001")

    assert [message["type"] for message in action_messages] == [
        "component_status",
        "action",
        "incident",
        "component_status",
        "component_status",
        "component_status",
        "recovery",
        "incident",
    ]
    assert incident_response.status_code == 200
    assert incident_response.json()["status"] == "resolved"


def test_fault_bypasses_investigation_and_containment() -> None:
    client, services = build_test_client("fault")
    with client:
        response = client.post("/ingest", json=make_raw_record())
        incident_response = client.get("/incidents/inc-000001")

    assert response.status_code == 200
    assert services.investigate.calls == []
    assert services.recover.calls
    assert incident_response.json()["status"] == "resolved"


def test_normal_detection_does_not_create_incident() -> None:
    client, services = build_test_client("normal")
    with client:
        response = client.post("/ingest", json=make_raw_record())
        incidents_response = client.get("/incidents")

    assert response.status_code == 200
    assert incidents_response.json() == []
    assert services.investigate.calls == []
    assert services.recover.calls == []


def test_duplicate_approval_does_not_submit_the_action_twice() -> None:
    client, services = build_test_client("attack")
    services.generator.applied = False
    with client:
        client.post("/ingest", json=make_raw_record())
        approval = {
            "incident_id": "inc-000001",
            "option_id": "opt-1",
            "approved_by": "operator",
        }

        first_response = client.post("/approve", json=approval)
        duplicate_response = client.post("/approve", json=approval)

    assert first_response.status_code == 200
    assert duplicate_response.status_code == 409
    assert len(services.generator.calls) == 1


def test_batch_ingest_and_invalid_source() -> None:
    client, services = build_test_client("normal")
    first_record = make_raw_record()
    second_record = make_raw_record()
    second_record["received_at"] = (
        datetime.now(timezone.utc) + timedelta(seconds=1)
    ).isoformat()

    with client:
        batch_response = client.post("/ingest", json=[first_record, second_record])
        invalid_response = client.post(
            "/ingest",
            json={
                "source": "unknown-source",
                "received_at": datetime.now(timezone.utc).isoformat(),
                "raw": {},
            },
        )

    assert batch_response.status_code == 200
    assert len(services.detect.requests) == 2
    assert invalid_response.status_code == 422
