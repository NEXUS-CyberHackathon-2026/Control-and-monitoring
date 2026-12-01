"""בדיקות הקשר חיצוני: עבודות בכביש, Waze, משטרה, מד"א."""
from tests.helpers import ev, failures, run


def test_roadwork_with_authorized_change_is_normal(engine):
    """העירייה מדווחת על עבודות, Waze על עומס, והרמזור משנה תזמון באופן מורשה → normal."""
    raw = [ev("10:01:00", "MAINTENANCE", "tc-01", report_type="road_work", text="עבודות בצומת"),
           ev("10:02:00", "TRAFFIC_ALERT", "tc-01", source="waze", alert_type="JAM"),
           ev("10:03:00", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=45)]
    out = run(engine, raw)
    assert out.contract["verdict"] == "normal"
    roles = {c["event_type"]: c["role"] for c in out.report["external_context"]}
    assert roles == {"MAINTENANCE": "explanation", "TRAFFIC_ALERT": "impact"}


def test_roadwork_explains_weak_anomaly(engine):
    raw = [ev("10:01:00", "MAINTENANCE", "tc-01", report_type="road_work"),
           ev("10:03:00", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=5)]
    out = run(engine, raw)
    assert out.contract["verdict"] == "normal"
    assert "פעילות מתוכננת" in out.contract["reason"]


def test_traffic_jam_alone_is_not_attack(engine):
    out = run(engine, [ev("10:02:00", "TRAFFIC_ALERT", "tc-01", source="waze", alert_type="JAM", level=5)])
    assert out.contract["verdict"] == "normal" and out.contract["evidence"] == []


def test_roadwork_does_not_cancel_real_compromise(engine):
    raw = failures("mgmt-01", 5) + [
        ev("10:05:00", "MAINTENANCE", "tc-01", report_type="road_work"),
        ev("10:05:50", "LOGIN", "mgmt-01", user="admin"),
        ev("10:06:30", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=2)]
    assert run(engine, raw).contract["verdict"] == "attack"


def test_mda_granted_priority_is_never_evidence(engine):
    raw = failures("mgmt-01", 5) + [
        ev("10:05:50", "LOGIN", "mgmt-01", user="admin"),
        ev("10:06:30", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=2),
        ev("10:07:00", "PRIORITY_REQUEST", "tc-01", source="mda", event_id="mda-1", result="granted")]
    out = run(engine, raw)
    assert out.contract["verdict"] == "attack" and "mda-1" not in out.contract["evidence"]
    mda = [c for c in out.report["external_context"] if c["event_id"] == "mda-1"][0]
    assert mda["role"] == "legitimate" and not mda["counted_as_evidence"]


def test_police_contradiction_alone_is_not_attack(engine):
    out = run(engine, [ev("10:08:00", "POLICE_REPORT", None, source="police",
                          text="השלט מראה כביש סגור אבל הכביש פתוח")])
    assert out.contract["verdict"] == "normal"


def test_police_contradiction_strengthens_existing_attack(engine):
    base = failures("mgmt-01", 5) + [
        ev("10:05:50", "LOGIN", "mgmt-01", user="admin"),
        ev("10:07:20", "CONTENT_CHANGE", "vms-01", actor="mgmt-01", new_text="כביש סגור")]
    police = ev("10:08:00", "POLICE_REPORT", None, source="police", event_id="pol-1",
                text="השלט מראה כביש סגור אבל הכביש פתוח")
    without = run(engine, base).contract
    with_report = run(engine, base + [police]).contract
    assert "pol-1" in with_report["evidence"]
    assert with_report["confidence"] > without["confidence"]
