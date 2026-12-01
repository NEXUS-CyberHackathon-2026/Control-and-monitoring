"""בדיקות ללוגיקת ההתאוששות (רכיב 6)."""
import copy
from typing import Any

import pytest
from fastapi.testclient import TestClient

from services.common.config import load_settings
from services.recover.main import create_app
from tests.conftest import ASSETS_PATH, CONTRACTS_DIR, read_example


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(CONTRACTS_DIR, ASSETS_PATH))


def request_with(statuses: dict[str, str], applied: list[dict[str, Any]] | None = None
                 ) -> dict[str, Any]:
    body = read_example("09_recover_request.json")
    body["component_status"] = [{"component_id": c, "status": s} for c, s in statuses.items()]
    if applied is not None:
        body["applied_actions"] = applied
    return body


def by_service(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row["service"]: row for row in result["services"]}


# ---------- תרחיש הדמו ----------
def test_demo_matches_contract_exactly(client: TestClient) -> None:
    result = client.post("/recover", json=read_example("09_recover_request.json")).json()
    assert result == read_example("09_recovery.json")


def test_key_order_matches_contract(client: TestClient) -> None:
    result = client.post("/recover", json=read_example("09_recover_request.json")).json()
    example = read_example("09_recovery.json")
    assert list(result) == list(example)
    assert list(result["services"][0]) == list(example["services"][0])


# ---------- מצב שירות ----------
def test_isolated_component_makes_service_down(client: TestClient) -> None:
    body = request_with({"mgmt-01": "ok", "tc-01": "isolated", "vms-01": "ok", "prio-01": "ok"})
    rows = by_service(client.post("/recover", json=body).json())
    assert rows["traffic_flow"]["status"] == "down"
    assert rows["traffic_flow"]["next_step"].startswith("לוודא שהאיום הוסר")


def test_unreported_affected_component_is_degraded(client: TestClient) -> None:
    body = request_with({"mgmt-01": "ok", "prio-01": "ok"})
    rows = by_service(client.post("/recover", json=body).json())
    assert rows["traffic_flow"]["status"] == "degraded"
    assert rows["road_info"]["status"] == "degraded"


def test_unrelated_unreported_service_not_listed(client: TestClient) -> None:
    result = client.post("/recover", json=read_example("09_recover_request.json")).json()
    names = {row["service"] for row in result["services"]}
    assert "video_monitoring" not in names and "parking" not in names


def test_reported_component_adds_its_service(client: TestClient) -> None:
    body = request_with({"mgmt-01": "ok", "tc-01": "ok", "vms-01": "ok",
                         "prio-01": "ok", "cam-01": "down"})
    rows = by_service(client.post("/recover", json=body).json())
    assert rows["video_monitoring"]["status"] == "down"


# ---------- עדיפויות ----------
def test_priorities_are_sequential(client: TestClient) -> None:
    body = request_with({c: "degraded" for c in ("tc-01", "vms-01", "prio-01", "cam-01", "pk-01")})
    result = client.post("/recover", json=body).json()
    assert [r["priority"] for r in result["services"]] == list(range(1, len(result["services"]) + 1))


def test_dependency_moves_traffic_before_emergency(client: TestClient) -> None:
    # prio-01 תלוי ב-tc-01: כששניהם פגועים, קודם מתקנים את הרמזור
    body = request_with({"mgmt-01": "ok", "tc-01": "degraded", "vms-01": "ok", "prio-01": "degraded"})
    order = [r["service"] for r in client.post("/recover", json=body).json()["services"]]
    assert order.index("traffic_flow") < order.index("emergency_priority")


def test_healthy_emergency_stays_first(client: TestClient) -> None:
    order = [r["service"] for r in client.post(
        "/recover", json=read_example("09_recover_request.json")).json()["services"]]
    assert order[0] == "emergency_priority"


# ---------- next_step ----------
def test_applied_restore_becomes_verify_step(client: TestClient) -> None:
    applied = [{"action_id": "act-9", "incident_id": "inc-001", "option_id": "opt-3",
                "action": "restore_config", "target": "tc-01", "mode": "approval", "applied": True}]
    body = request_with({"mgmt-01": "ok", "tc-01": "degraded", "vms-01": "ok", "prio-01": "ok"},
                        applied)
    rows = by_service(client.post("/recover", json=body).json())
    assert rows["traffic_flow"]["next_step"] == "לבדוק שה-restore_config ל-tc-01 הצליח"


def test_not_applied_action_is_ignored(client: TestClient) -> None:
    applied = [{"action_id": "act-9", "incident_id": "inc-001", "option_id": "opt-3",
                "action": "restore_config", "target": "tc-01", "mode": "approval", "applied": False}]
    body = request_with({"mgmt-01": "ok", "tc-01": "degraded", "vms-01": "ok", "prio-01": "ok"},
                        applied)
    rows = by_service(client.post("/recover", json=body).json())
    assert rows["traffic_flow"]["next_step"] == "restore_config ל-tc-01 מגיבוי"


def test_every_service_has_next_step(client: TestClient) -> None:
    body = request_with({c: "down" for c in ("tc-01", "vms-01", "prio-01", "cam-01", "pk-01")})
    for row in client.post("/recover", json=body).json()["services"]:
        assert row["next_step"]


# ---------- התקדמות עד resolved ----------
def test_repeated_calls_until_resolved(client: TestClient) -> None:
    steps = [
        {"mgmt-01": "isolated", "tc-01": "degraded", "vms-01": "degraded", "prio-01": "ok"},
        {"mgmt-01": "ok", "tc-01": "degraded", "vms-01": "degraded", "prio-01": "ok"},
        {"mgmt-01": "ok", "tc-01": "ok", "vms-01": "degraded", "prio-01": "ok"},
        {"mgmt-01": "ok", "tc-01": "ok", "vms-01": "ok", "prio-01": "ok"},
    ]
    progress = []
    for statuses in steps:
        result = client.post("/recover", json=request_with(statuses)).json()
        progress.append(result["progress_pct"])
    assert progress == sorted(progress) and progress[0] == 50
    assert result["overall"] == "resolved" and result["progress_pct"] == 100
    assert all(r["status"] == "ok" for r in result["services"])


def test_not_resolved_never_reports_100(client: TestClient) -> None:
    body = request_with({"mgmt-01": "ok", "tc-01": "ok", "vms-01": "ok", "prio-01": "ok",
                         "cam-01": "ok", "pk-01": "degraded"})
    result = client.post("/recover", json=body).json()
    assert result["overall"] == "recovering" and result["progress_pct"] < 100


def test_request_is_not_mutated(client: TestClient) -> None:
    body = read_example("09_recover_request.json")
    original = copy.deepcopy(body)
    client.post("/recover", json=body)
    assert body == original


# ---------- הגדרות ----------
def test_gen_dry_run_defaults_true(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEN_DRY_RUN", raising=False)
    assert load_settings(8005).gen_dry_run is True


def test_gen_dry_run_can_be_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEN_DRY_RUN", "0")
    assert load_settings(8005).gen_dry_run is False

def test_missing_entry_does_not_resolve(client):
    body = request_with({"tc-01": "ok", "vms-01": "ok", "prio-01": "ok"})
    result = client.post("/recover", json=body).json()
    assert result["overall"] == "recovering" and result["progress_pct"] < 100

def test_affected_component_without_service_list(client):
    body = request_with({"mgmt-01": "ok", "vms-01": "ok"})
    body["investigation"]["affected_services"] = []
    result = client.post("/recover", json=body).json()
    assert by_service(result)["traffic_flow"]["status"] == "degraded"

@pytest.mark.parametrize("field", ["entry_point", "affected_components"])
def test_unknown_nested_component(client, field):
    body = read_example("09_recover_request.json")
    body["investigation"][field] = "ghost" if field == "entry_point" else ["ghost"]
    assert client.post("/recover", json=body).status_code == 422

def test_mismatched_incident(client):
    body = read_example("09_recover_request.json")
    body["applied_actions"][0]["incident_id"] = "different"
    assert client.post("/recover", json=body).status_code == 422

def test_duplicate_status(client):
    body = read_example("09_recover_request.json")
    body["component_status"].append({"component_id": "mgmt-01", "status": "ok"})
    assert client.post("/recover", json=body).status_code == 422

def test_missing_affected_service_provider(client):
    body = request_with({"mgmt-01": "ok", "tc-01": "ok", "vms-01": "ok"})
    body["investigation"]["affected_services"].append("parking")
    result = client.post("/recover", json=body).json()
    assert by_service(result)["parking"]["status"] == "degraded"
    assert result["overall"] == "recovering"
