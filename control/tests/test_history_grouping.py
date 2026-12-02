"""B1–B4: ניתוח מלא, קיבוץ אירועים, מזהה אירוע בהודעת זיהוי, ונקודות היסטוריה."""
import asyncio
from datetime import datetime, timedelta, timezone

import httpx

from app.clients.detect_client import DetectClient
from app.services.incident_grouping import (DetectionContext, IncidentContext, best_match,
                                            categories_from_analysis, evaluate)
from tests.test_orchestration import FakeServiceClients, build_test_client

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
WINDOW = timedelta(minutes=5)


# ===== B2: לוגיקת הקיבוץ (טהורה) =====

def incident(**overrides):
    base = dict(incident_id="inc-1", verdict="attack", open=True, last_event_time=T0 + timedelta(minutes=6),
                components={"mgmt-01", "tc-01"}, evidence={"e1", "e2", "e3", "e4"},
                categories={"credential_attack"}, external_ips={"185.220.101.7"})
    base.update(overrides)
    return IncidentContext(**base)


def detection(**overrides):
    base = dict(detection_id="det-2", verdict="attack", window_start=T0 + timedelta(minutes=2),
                window_end=T0 + timedelta(minutes=7), components={"mgmt-01"}, evidence={"e3", "e4", "e5"},
                categories={"credential_attack", "tampering"}, external_ips={"185.220.101.7"})
    base.update(overrides)
    return DetectionContext(**base)


def test_continuing_attack_is_merged_with_rationale():
    match, _ = evaluate(incident(), detection(), WINDOW, 0.25)
    assert match and match.incident_id == "inc-1"
    assert "same external IP 185.220.101.7" in match.rationale and "evidence overlap 67%" in match.rationale


def test_blocking_conditions():
    cases = {
        "different verdict": detection(verdict="fault"),
        "time gap": detection(window_start=T0 + timedelta(minutes=10), window_end=T0 + timedelta(minutes=15)),
        "different external IPs": detection(external_ips={"45.155.205.9"}),
        "different category": detection(categories={"exfiltration"}),
        "no shared component": detection(components={"cam-01"}),
        "evidence overlap": detection(evidence={"e3", "x1", "x2", "x3", "x4"}),
    }
    for expected, candidate in cases.items():
        match, why = evaluate(incident(), candidate, WINDOW, 0.25)
        assert match is None and expected.split()[-1] in why, (expected, why)


def test_missing_context_does_not_block_but_evidence_still_required():
    assert evaluate(incident(categories=set(), external_ips=set()), detection(), WINDOW, 0.25)[0] is not None
    assert best_match([incident(incident_id="a", evidence={"z"}),
                       incident(incident_id="b")], detection(), WINDOW, 0.25).incident_id == "b"


def test_categories_from_analysis_respect_verdict():
    analysis = {"analysis": {"ml": {"top_features": [{"feature": "success_after_failures"},
                                                     {"feature": "min_battery"}]}},
                "evidence": [{"type": "brute_force"}, {"type": "low_battery"}]}
    assert categories_from_analysis("attack", analysis) == {"credential_attack"}
    assert categories_from_analysis("fault", analysis) == {"power"}
    assert categories_from_analysis("attack", None) == set()


# ===== אינטגרציה: זרימה מלאה עם לקוחות מדומים =====

class FullDetector:
    """כמו FakeDetector אבל עם /detect/full (B1)."""

    def __init__(self, verdict):
        self.verdict, self.requests = verdict, []

    async def detect(self, request):
        raise AssertionError("detect_full should be used")

    async def detect_full(self, request):
        self.requests.append(request)
        n = len(self.requests)
        detection = {"detection_id": f"det-{n:03d}", "verdict": self.verdict, "confidence": 0.9,
                     "components": ["mgmt-01", "tc-01"], "evidence": [e["event_id"] for e in request["events"]],
                     "reason": "synthetic"}
        analysis = {"detection_id": detection["detection_id"], "verdict": self.verdict,
                    "evidence": [{"type": "brute_force"}],
                    "analysis": {"ml": {"probabilities": {"normal": 0.05, "fault": 0.05, "attack": 0.9},
                                        "anomaly_score": 0.97,
                                        "top_features": [{"feature": "success_after_failures"}]}}}
        return {"detection": detection, "analysis": analysis}


def record(second):
    return {"source": "city_system", "received_at": (T0 + timedelta(seconds=second)).isoformat(),
            "raw": "x"}


def build(verdict="attack"):
    client, services = build_test_client(verdict)
    services.detect = FullDetector(verdict)
    client.app.state.orchestration.clients = services
    return client, services


def test_repeated_detections_group_into_one_incident_and_investigate_once():
    client, services = build()
    with client:
        with client.websocket_connect("/ws") as ws:
            for _ in range(6):
                ws.receive_json()
            for s in range(5):
                assert client.post("/ingest", json=record(s)).status_code == 200
            messages = [ws.receive_json() for _ in range(8 + 4 * 4)]   # חדש: 8; כל צירוף: event, status, detection, incident_update
        incidents = client.get("/incidents").json()
        log = client.get("/incidents/inc-000001/detections").json()

    assert len(incidents) == 1 and incidents[0]["detection_count"] == 5
    assert len(services.investigate.calls) == 1                       # אין הצפה של חקירות
    assert incidents[0]["detection_ids"] == [f"det-{n:03d}" for n in range(1, 6)]
    assert incidents[0]["categories"] == ["credential_attack"]
    assert {e["event_id"] for e in incidents[0]["events"]} == {f"evt-{n:03d}" for n in range(1, 6)}
    assert log["total"] == 5 and log["items"][1]["added_event_ids"] == ["evt-002"]
    assert "evidence overlap" in log["items"][1]["rationale"]

    detections = [m for m in messages if m["type"] == "detection"]
    assert [m["data"]["trigger_event_id"] for m in detections] == [f"evt-{n:03d}" for n in range(1, 6)]
    assert [m["seq"] for m in detections] == [1, 2, 3, 4, 5]
    assert all(m["data"]["analysis_available"] for m in detections)
    updates = [m for m in messages if m["type"] == "incident_update"]
    assert len(updates) == 4 and updates[-1]["data"]["detection_count"] == 5


def test_history_endpoints_and_pagination():
    client, _ = build()
    with client:
        for s in range(6):
            client.post("/ingest", json=record(s))
        page1 = client.get("/events", params={"limit": 4}).json()
        page2 = client.get("/events", params={"after_seq": page1["next_after_seq"]}).json()
        window = client.get("/events", params={"since": (T0 + timedelta(seconds=2)).isoformat(),
                                               "until": (T0 + timedelta(seconds=3)).isoformat()}).json()
        dets = client.get("/detections", params={"after_seq": 3}).json()
        analysis = client.get("/detections/det-001/analysis").json()
        event = client.get("/events/evt-002").json()
        options = client.get("/incidents/inc-000001/options")
        recovery = client.get("/incidents/inc-000001/recovery").json()
        filtered = client.get("/incidents", params={"status": "containing", "limit": 1})
        none = client.get("/incidents", params={"verdict": "fault"}).json()
        components = client.get("/components").json()
        stats = client.get("/stats").json()
        missing = client.get("/detections/det-999/analysis")

    assert [i["seq"] for i in page1["items"]] == [1, 2, 3, 4] and page1["has_more"] is True
    assert [i["seq"] for i in page2["items"]] == [5, 6] and page2["has_more"] is False
    assert page2["latest_seq"] == 6
    assert [i["event"]["event_id"] for i in window["items"]] == ["evt-003", "evt-004"]
    assert [d["seq"] for d in dets["items"]] == [4, 5, 6]
    assert analysis["analysis"]["analysis"]["ml"]["anomaly_score"] == 0.97
    assert event["detection"]["detection"]["detection_id"] == "det-002" and event["incident_ids"] == ["inc-000001"]
    assert options.status_code == 200 and options.json()["options"][0]["option_id"] == "opt-1"
    assert recovery == []                                              # attack: אין התאוששות לפני אישור
    assert filtered.headers["X-Total-Count"] == "1" and len(filtered.json()) == 1
    assert none == []
    assert {c["component_id"] for c in components} >= {"mgmt-01", "tc-01"} and components[0]["status"]
    assert stats["events_total"] == 6 and stats["detections_by_verdict"] == {"attack": 6}
    assert stats["incidents_total"] == 1 and stats["latest_seq"] == 6
    assert missing.status_code == 404


def test_fault_recovery_history_is_kept():
    client, _ = build("fault")
    with client:
        client.post("/ingest", json=record(0))
        recovery = client.get("/incidents/inc-000001/recovery").json()
    assert recovery and recovery[-1]["overall"] == "resolved"


def test_continuing_fault_after_resolution_is_counted_not_reopened():
    client, services = build("fault")      # fault → recovery → resolved מיד, אבל הזיהוי ממשיך
    with client:
        for s in range(3):
            client.post("/ingest", json=record(s))
        incidents = client.get("/incidents").json()
    assert len(incidents) == 1 and incidents[0]["status"] == "resolved"
    assert incidents[0]["detections_after_resolution"] == 2 and incidents[0]["detection_count"] == 3
    assert len(services.recover.calls) == 1                           # ההתאוששות לא הופעלה שוב
    assert "continues after recovery reported resolved" in incidents[0]["merge_log"][-1]["rationale"]


def test_resolved_incident_needs_stricter_overlap():
    weak = detection(evidence={"e4", "x1", "x2"})                     # 33% – מספיק לפתוח, לא לסגור
    assert evaluate(incident(), weak, WINDOW, 0.25)[0] is not None
    match, why = evaluate(incident(open=False), weak, WINDOW, 0.25)
    assert match is None and "stricter" in why
    open_one, closed_one = incident(incident_id="open"), incident(incident_id="closed", open=False)
    assert best_match([closed_one, open_one], detection(), WINDOW, 0.25).incident_id == "open"


def test_analysis_retention_evicts_old_analyses():
    client, _ = build()
    client.app.state.orchestration.state.configure_retention(alerts=2, normal=1, detections=100)
    with client:
        for s in range(4):
            client.post("/ingest", json=record(s))
        middle = client.get("/detections/det-002").json()
        evicted = client.get("/detections/det-002/analysis")
        kept = client.get("/detections/det-003/analysis")
    assert middle["analysis_available"] is False and evicted.status_code == 404 and kept.status_code == 200


def test_old_clients_without_detect_full_still_work():
    client, services = build_test_client("normal")     # FakeDetector – רק detect()
    with client:
        assert client.post("/ingest", json=record(0)).status_code == 200
        dets = client.get("/detections").json()["items"]
    assert dets[0]["analysis_available"] is False and dets[0]["trigger_event_id"] == "evt-001"


def test_detect_client_falls_back_to_detect_on_404(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request.url.path)
        if request.url.path == "/detect/full":
            return httpx.Response(404, json={"detail": "Not Found"})
        return httpx.Response(200, json={"detection_id": "d", "verdict": "normal", "confidence": 0.9,
                                         "components": [], "evidence": [], "reason": "r"})

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    result = asyncio.run(DetectClient("http://detect").detect_full({"events": []}))
    assert calls == ["/detect/full", "/detect"] and result["analysis"] is None
    assert result["detection"]["detection_id"] == "d"


def test_incident_opening_and_latest_analyses_survive_retention():
    client, _ = build()
    client.app.state.orchestration.state.configure_retention(alerts=2, normal=1, detections=100)
    with client:
        for s in range(6):
            client.post("/ingest", json=record(s))
        opening = client.get("/detections/det-001/analysis")
        latest = client.get("/detections/det-006/analysis")
        middle = client.get("/detections/det-002/analysis")
        previous_latest = client.get("/detections/det-005").json()
    assert opening.status_code == 200 and latest.status_code == 200      # מוצמדים
    assert middle.status_code == 404                                      # נפלט ב-FIFO
    assert previous_latest["analysis_available"] is True                  # עדיין בתוך מגבלת ה-FIFO (2)
