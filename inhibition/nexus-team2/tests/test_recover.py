"""בדיקות לרכיב 6: התאוששות."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from services.common.loader import ContractLoadError
from services.recover.main import create_app
from tests.conftest import ASSETS_PATH, CONTRACTS_DIR, read_example


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(CONTRACTS_DIR, ASSETS_PATH))


# ---------- תקינות ----------
def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"service": "recover", "status": "ok"}


def test_recover_returns_recovery_file_exactly(client: TestClient) -> None:
    response = client.post("/recover", json=read_example("09_recover_request.json"))
    assert response.status_code == 200
    assert response.json() == read_example("09_recovery.json")


# ---------- קלט לא תקין ----------
def test_bad_component_status_is_rejected(client: TestClient) -> None:
    body = read_example("09_recover_request.json")
    body["component_status"][0]["status"] = "broken"
    assert client.post("/recover", json=body).status_code == 422


def test_missing_investigation_is_rejected(client: TestClient) -> None:
    body = read_example("09_recover_request.json")
    del body["investigation"]
    assert client.post("/recover", json=body).status_code == 422


def test_bad_applied_action_is_rejected(client: TestClient) -> None:
    body = read_example("09_recover_request.json")
    body["applied_actions"][0]["mode"] = "manual"
    assert client.post("/recover", json=body).status_code == 422


def test_unknown_component_is_rejected(client: TestClient) -> None:
    body = read_example("09_recover_request.json")
    body["component_status"].append({"component_id": "xx-99", "status": "ok"})
    response = client.post("/recover", json=body)
    assert response.status_code == 422
    assert "xx-99" in response.json()["detail"]


# ---------- קבצים חסרים / פגומים ----------
def test_missing_contracts_dir_fails_fast(tmp_path: Path) -> None:
    with pytest.raises(ContractLoadError, match="09_recovery.json"):
        create_app(tmp_path / "missing", ASSETS_PATH)


def test_broken_json_fails_fast(broken_contracts_dir: Path) -> None:
    with pytest.raises(ContractLoadError, match="Invalid JSON"):
        create_app(broken_contracts_dir, ASSETS_PATH)
