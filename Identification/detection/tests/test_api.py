"""בדיקות API. דורשות fastapi + httpx (pip install -r requirements.txt)."""
import json

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

import config  # noqa: E402
from main import app  # noqa: E402

client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200 and r.json() == {"service": "detect", "status": "ok"}


def test_detect_returns_contract():
    body = json.loads(config.SAMPLE_EVENTS_PATH.read_text(encoding="utf-8"))
    body.pop("_description")
    r = client.post("/detect", json=body)
    assert r.status_code == 200
    data = r.json()
    assert set(data) == {"detection_id", "verdict", "confidence", "components", "evidence", "reason"}
    assert data["verdict"] == "attack"


def test_detect_empty_window():
    r = client.post("/detect", json={"window_start": "2026-12-01T10:04:00Z",
                                     "window_end": "2026-12-01T10:09:00Z", "events": []})
    assert r.status_code == 200 and r.json()["verdict"] == "normal"


def test_detect_missing_window_is_422():
    assert client.post("/detect", json={"events": []}).status_code == 422


def test_detect_reversed_window_is_422():
    r = client.post("/detect", json={"window_start": "2026-12-01T10:09:00Z",
                                     "window_end": "2026-12-01T10:04:00Z", "events": []})
    assert r.status_code == 422


def test_analysis_endpoint():
    body = json.loads(config.SAMPLE_EVENTS_PATH.read_text(encoding="utf-8"))
    r = client.post("/detect/analysis", json=body)
    assert r.status_code == 200 and r.json()["entry_point"]["component_id"] == "mgmt-01"


def test_detect_full_matches_detect_and_analysis():
    from fastapi.testclient import TestClient
    from main import app
    import config, json
    client = TestClient(app)
    req = json.loads(config.SAMPLE_EVENTS_PATH.read_text(encoding="utf-8"))
    full = client.post("/detect/full", json=req).json()
    assert full["detection"] == client.post("/detect", json=req).json()
    assert full["analysis"] == client.post("/detect/analysis", json=req).json()
