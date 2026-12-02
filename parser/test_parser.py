"""בדיקות למעבד המידע: שני פורמטי הקלט, העשרה, ואנליטיקה. הרצה: pytest parser"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import parser as service  # noqa: E402
from processing.analytics import StreamAnalytics  # noqa: E402
from processing.catalog import Catalog  # noqa: E402
from processing.normalize import ParseError, normalize  # noqa: E402

CATALOG = Catalog.default()
CONTRACT_FIELDS = {"event_id", "time", "source", "component_id", "event_type", "actor", "details"}


def city(raw, received_at="2026-12-01T10:00:01Z"):
    return {"source": "city_system", "received_at": received_at, "raw": raw}


# ===== פורמט Control (3 שדות) =====

def test_city_health_control_format():
    e = normalize(city("2026-12-01T10:00:00Z mgmt-01 HEALTH generator_event_id=gen-0000001 severity=informational "
                       "status=ok metric=cpu_pct value=32 memory_pct=56 uptime_sec=86400"), CATALOG, "evt-1")
    assert CONTRACT_FIELDS <= e.keys()
    assert e["time"] == "2026-12-01T10:00:00Z" and e["received_at"] == "2026-12-01T10:00:01Z"
    assert e["ingest_delay_sec"] == 1.0
    assert e["generator_event_id"] == "gen-0000001" and e["severity"] == "informational"
    assert "generator_event_id" not in e["details"] and "severity" not in e["details"]
    assert e["metrics"] == {"status_level": 0, "cpu_pct": 32, "memory_pct": 56, "uptime_sec": 86400}
    assert e["component_type"] == "mgmt_server" and e["category"] == "telemetry"


def test_config_change_actor_and_unsafe_value():
    e = normalize(city("2026-12-01T10:07:01Z tc-01 CONFIG_CHANGE generator_event_id=gen-9 severity=informational "
                       "actor=mgmt-01 user=admin param=green_sec old=30 new=2"), CATALOG)
    assert e["actor"] == "mgmt-01" and "actor" not in e["details"]
    assert e["metrics"]["delta"] == -28 and e["metrics"]["delta_pct"] == -93.3
    assert "unsafe_green_sec" in e["tags"] and e["category"] == "change"


def test_network_enrichment_external_destination():
    e = normalize(city("2026-12-01T10:00:04Z mgmt-01 NETWORK src_ip=10.0.0.5 dst_ip=185.220.101.7 dst_port=4444 "
                       "protocol=tcp bytes_sent=50000000 bytes_received=1000 duration_ms=900 result=allowed"), CATALOG)
    assert e["details"]["src_component"] == "mgmt-01" and "dst_component" not in e["details"]
    assert e["metrics"]["external_dst"] == 1 and e["metrics"]["bytes_out_external"] == 50_000_000
    assert {"external_dst", "uncommon_port"} <= set(e["tags"])


def test_login_from_component_ip_is_lateral_hint():
    e = normalize(city("2026-12-01T10:00:08Z mgmt-01 LOGIN_FAILED user=admin src_ip=10.2.0.21 method=ssh "
                       "result=failure reason=bad_password"), CATALOG)
    assert e["severity"] == "warning"           # ברירת מחדל כשאין severity בשורה
    assert e["details"]["src_component"] == "cam-01"
    assert {"login_from_component", "auth_failure", "privileged_account"} <= set(e["tags"])


def test_police_mda_waze_control_format():
    police = normalize({"source": "police", "received_at": "2026-12-01T10:00:30Z",
                        "raw": {"report_time": "2026-12-01T10:00:16Z", "location": "צומת הרצל",
                                "text": "השלט מראה כביש סגור", "report_type": "other",
                                "generator_event_id": "gen-9", "severity": "informational"}}, CATALOG)
    assert police["time"] == "2026-12-01T10:00:16Z" and police["component_id"] == "vms-01"
    assert police["ingest_delay_sec"] == 14.0
    mda = normalize({"source": "mda", "received_at": "2026-12-01T10:00:18Z",
                     "raw": {"ambulance_id": "amb-17", "intersection": "tc-01", "request": "priority",
                             "result": "denied", "severity": "warning"}}, CATALOG)
    assert mda["component_id"] == "tc-01" and mda["metrics"]["granted"] == 0 and mda["severity"] == "warning"
    waze = normalize({"source": "waze", "received_at": "2026-12-01T10:00:22Z",
                      "raw": {"alert_type": "JAM", "street": "Herzl", "level": 4, "reports": 12}}, CATALOG)
    assert waze["component_id"] == "tc-01" and waze["metrics"] == {"level": 4, "reports": 12}


# ===== פורמט dataset מלא (8 שדות), כולל כינויי רכיבים מהתיעוד =====

def test_dataset_format_with_doc_aliases():
    e = normalize({"event_id": "gen-0000002", "timestamp": "2026-12-01T10:00:02Z",
                   "received_at": "2026-12-01T10:00:03Z", "source": "city_system", "component_id": "tl-01",
                   "event_type": "STATUS", "severity": "informational",
                   "raw": {"status": "up", "phase": "green", "green_sec": 30, "plan": "normal"}}, CATALOG)
    assert e["component_id"] == "tc-01" and e["event_id"] == "gen-0000002"
    assert e["generator_event_id"] == "gen-0000002" and e["metrics"]["green_sec"] == 30


def test_dataset_waze_without_component():
    e = normalize({"event_id": "gen-11", "timestamp": "2026-12-01T10:00:20Z", "received_at": "2026-12-01T10:00:22Z",
                   "source": "waze", "component_id": None, "event_type": "TRAFFIC_ALERT", "severity": "informational",
                   "raw": {"alert_type": "JAM", "street": "יפו", "level": 2, "reports": 3}}, CATALOG)
    assert e["component_id"] is None and e["time"] == "2026-12-01T10:00:20Z"


@pytest.mark.parametrize("record", [
    {"source": "city_system", "received_at": "2026-12-01T10:00:00Z", "raw": "2026-12-01T10:00:00Z xx-99 HEALTH a=1"},
    {"source": "city_system", "received_at": "2026-12-01T10:00:00Z", "raw": "garbage"},
    {"source": "unknown", "received_at": "2026-12-01T10:00:00Z", "raw": {}},
    {"source": "waze", "raw": {"street": "x"}},
])
def test_bad_records_raise(record):
    with pytest.raises(ParseError):
        normalize(record, CATALOG)


# ===== מול הקוד האמיתי של המחולל =====

def test_every_generator_event_parses_both_formats():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gen"))
    from generator_config import Settings
    from simulator import Simulator
    sim = Simulator(Settings(seed=3, attack_start_seconds=20, attack_step_gap_seconds=5))
    t0 = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
    seen = set()
    for second in range(900):
        for labeled in sim.step(t0 + timedelta(seconds=second)):
            a = normalize(labeled.event.to_ingest_record(), CATALOG)
            b = normalize(labeled.event.to_dict(), CATALOG)
            assert a["generator_event_id"] == b["generator_event_id"] == labeled.event.event_id
            assert (a["event_type"], a["component_id"], a["severity"]) == (b["event_type"], b["component_id"],
                                                                            b["severity"])
            assert a["metrics"] == b["metrics"]
            seen.add(a["event_type"])
    assert {"HEALTH", "STATUS", "NETWORK", "LOGIN", "LOGIN_FAILED", "CONFIG_CHANGE", "CONTENT_CHANGE",
            "TRAFFIC_ALERT", "POLICE_REPORT", "PRIORITY_REQUEST"} <= seen


# ===== אנליטיקה =====

def _health(t, cpu):
    return normalize(city(f"{t} mgmt-01 HEALTH status=ok metric=cpu_pct value={cpu} memory_pct=50 uptime_sec=9999",
                          t), CATALOG)


def test_ewma_flags_cpu_spike_and_builds_band():
    a = StreamAnalytics(bucket_seconds=10)
    t0 = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
    for i in range(40):
        a.ingest(_health((t0 + timedelta(seconds=10 * i)).strftime("%Y-%m-%dT%H:%M:%SZ"), 30 + (i % 3)))
    found = a.ingest(_health((t0 + timedelta(seconds=400)).strftime("%Y-%m-%dT%H:%M:%SZ"), 99))
    assert any(x["kind"] == "metric_spike" and x["metric"] == "cpu_pct" for x in found)
    series = a.metric_series("cpu_pct")["series"][0]
    assert series["component_id"] == "mgmt-01" and series["points"][-1]["anomaly"] is True
    assert {"t", "v", "expected", "upper", "lower"} <= series["points"][0].keys()


def test_state_tag_fires_once_while_state_persists():
    a = StreamAnalytics()
    change = normalize(city("2026-12-01T10:00:00Z vms-01 CONTENT_CHANGE actor=mgmt-01 user=admin "
                            "old_text=DRIVE_SAFE new_text=ROAD_CLOSED"), CATALOG)
    assert any(x["metric"] == "unknown_sign_message" for x in a.ingest(change))
    for s in range(1, 6):
        heartbeat = normalize(city(f"2026-12-01T10:00:0{s}Z vms-01 STATUS status=up message=ROAD_CLOSED"), CATALOG)
        assert not any(x["metric"] == "unknown_sign_message" for x in a.ingest(heartbeat))


def test_rate_spike_on_login_failures():
    a = StreamAnalytics(bucket_seconds=10)
    t0 = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
    for i in range(60):    # שגרה: אירוע אחד לכל דלי
        a.ingest(_health((t0 + timedelta(seconds=10 * i)).strftime("%Y-%m-%dT%H:%M:%SZ"), 30))
    t = (t0 + timedelta(seconds=605)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for _ in range(8):
        a.ingest(normalize(city(f"{t} mgmt-01 LOGIN_FAILED user=admin src_ip=185.220.101.7 method=password "
                                f"result=failure reason=bad_password"), CATALOG))
    found = a.ingest(_health((t0 + timedelta(seconds=630)).strftime("%Y-%m-%dT%H:%M:%SZ"), 30))
    assert any(x["kind"] == "rate_spike" and x["metric"] == "login_failed" for x in found)
    assert a.overview()["external_ips"][0]["ip"] == "185.220.101.7"


# ===== שרת =====

def test_service_endpoints():
    client = TestClient(service.app)
    client.post("/analytics/reset")
    assert client.get("/health").json() == {"service": "parser", "status": "ok"}
    r = client.post("/parse", json=city("2026-12-01T10:07:01Z tc-01 CONFIG_CHANGE actor=mgmt-01 param=green_sec "
                                        "old=30 new=2"))
    assert r.status_code == 200 and r.json()["event_id"].startswith("evt-")
    assert client.post("/parse", json={"source": "city_system", "raw": "bad"}).status_code == 400
    batch = client.post("/parse/batch", json=[city("2026-12-01T10:07:02Z cam-01 STATUS status=up stream=ok fps=25 "
                                                   "latency_ms=80"), {"source": "nope"}]).json()
    assert len(batch["events"]) == 1 and batch["errors"][0]["index"] == 1
    charts = client.get("/analytics/charts").json()
    assert {"overview", "volume", "security", "metrics", "heatmap", "network", "anomalies"} <= charts.keys()
    assert charts["overview"]["totals"]["events"] == 2
    assert client.get("/analytics/metrics/fps").json()["series"][0]["component_id"] == "cam-01"
    assert "<html" in client.get("/dashboard").text
