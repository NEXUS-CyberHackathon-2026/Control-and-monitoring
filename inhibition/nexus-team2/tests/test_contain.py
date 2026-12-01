"""בדיקות לרכיב 5: בלימה."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from services.common.loader import ContractLoadError
from services.common.schemas import Action
from services.contain.gen_client import GenClient
from services.contain.main import create_app
from tests.conftest import ASSETS_PATH, CONTRACTS_DIR, read_example


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(CONTRACTS_DIR, ASSETS_PATH))


# ---------- תקינות ----------
def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"service": "contain", "status": "ok"}


def test_finding_is_accepted(client: TestClient) -> None:
    response = client.post("/contain/finding", json=read_example("06_finding.json"))
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_finding_is_stored_by_incident(client: TestClient) -> None:
    client.post("/contain/finding", json=read_example("06_finding.json"))
    stored = client.app.state.service.findings_by_incident
    assert [f.finding_id for f in stored["inc-001"]] == ["f-1"]


# היה: השוואה מלאה ל-07_options.json. הפלט דינמי עכשיו, ולכן בודקים התאמה למבנה החוזה.
def test_contain_returns_options_in_contract_shape(client: TestClient) -> None:
    response = client.post("/contain", json=read_example("06_investigation.json"))
    assert response.status_code == 200
    example = read_example("07_options.json")
    body = response.json()
    assert list(body) == list(example)
    assert body["incident_id"] == "inc-001"
    assert body["options"]
    for option in body["options"]:
        assert list(option) == list(example["options"][0])


# היה: יציבות מול הקובץ הקבוע. עכשיו: אותו קלט -> אותו פלט.
def test_contain_response_is_stable_between_calls(client: TestClient) -> None:
    body = read_example("06_investigation.json")
    first = client.post("/contain", json=body).json()
    second = client.post("/contain", json=body).json()
    assert first == second


# ---------- קלט לא תקין ----------
def test_finding_missing_field_is_rejected(client: TestClient) -> None:
    body = read_example("06_finding.json")
    del body["is_final"]
    assert client.post("/contain/finding", json=body).status_code == 422


def test_investigation_bad_severity_is_rejected(client: TestClient) -> None:
    body = read_example("06_investigation.json")
    body["severity"] = "huge"
    assert client.post("/contain", json=body).status_code == 422


def test_investigation_unknown_service_is_rejected(client: TestClient) -> None:
    body = read_example("06_investigation.json")
    body["affected_services"] = ["teleportation"]
    assert client.post("/contain", json=body).status_code == 422


def test_unknown_component_is_rejected(client: TestClient) -> None:
    body = read_example("06_finding.json")
    body["component_id"] = "xx-99"
    response = client.post("/contain/finding", json=body)
    assert response.status_code == 422
    assert "xx-99" in response.json()["detail"]


def test_malformed_json_body_is_rejected(client: TestClient) -> None:
    response = client.post(
        "/contain", content="{not json", headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 422


# ---------- קבצים חסרים / פגומים ----------
def test_missing_contracts_dir_fails_fast(tmp_path: Path) -> None:
    with pytest.raises(ContractLoadError, match="07_options.json"):
        create_app(tmp_path / "missing", ASSETS_PATH)


def test_missing_assets_fails_fast(tmp_path: Path) -> None:
    with pytest.raises(ContractLoadError, match="assets.json"):
        create_app(CONTRACTS_DIR, tmp_path / "assets.json")


def test_broken_json_fails_fast(broken_contracts_dir: Path) -> None:
    with pytest.raises(ContractLoadError, match="Invalid JSON"):
        create_app(broken_contracts_dir, ASSETS_PATH)


# ---------- לקוח המחולל ----------
def test_gen_client_dry_run_sends_nothing() -> None:
    action = Action.model_validate(read_example("08_action.json"))
    gen_client = GenClient("http://127.0.0.1:1", dry_run=True)  # פורט שלא קיים
    assert gen_client.send_action(action) is None  # לא נזרקה שגיאת רשת = לא נשלח
