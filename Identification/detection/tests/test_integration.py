"""בדיקת מקצה לקצה: תרחיש הדמו של NEXUS, וחוזה התשובה."""
import json
import random

import config
from api.schemas import Detection, DetectionReport


def _demo():
    return json.loads(config.SAMPLE_EVENTS_PATH.read_text(encoding="utf-8"))


def _analyze(engine, req):
    return engine.analyze(req["window_start"], req["window_end"], req["events"])


def test_demo_scenario_is_attack(engine):
    out = _analyze(engine, _demo())
    c, r = out.contract, out.report
    assert c["verdict"] == "attack"
    assert {"mgmt-01", "tc-01", "vms-01"} <= set(c["components"])
    assert {"evt-000118", "evt-000123", "evt-000124"} <= set(c["evidence"])
    assert "evt-000131" not in c["evidence"]                 # בקשת מד"א תקינה – לא ראיה
    assert "evt-000101" not in c["evidence"]                 # הסוללה של pk-01 – אירוע נפרד
    assert r["entry_point"]["component_id"] == "mgmt-01"
    assert r["severity"] == "critical"
    assert r["recommended_next_step"] == "investigation"
    assert [o["components"] for o in r["other_incidents"] if o["verdict"] == "fault"] == [["pk-01"]]
    assert [s["event_id"] for s in r["attack_sequence"]][:1] == ["evt-000112"]


def test_contract_has_exactly_the_six_fields(engine):
    out = _analyze(engine, _demo())
    assert set(out.contract) == {"detection_id", "verdict", "confidence", "components", "evidence", "reason"}
    Detection(**out.contract)                    # ולידציה מול מודל החוזה (extra='forbid')
    DetectionReport(**out.report)                # ולידציה של הדוח המורחב


def test_all_components_exist_in_assets(engine):
    out = _analyze(engine, _demo())
    assert all(engine.graph.exists(c) for c in out.contract["components"])


def test_same_request_same_answer_even_if_shuffled(engine):
    req = _demo()
    first = _analyze(engine, req).contract
    shuffled = dict(req, events=random.Random(3).sample(req["events"], len(req["events"])))
    assert _analyze(engine, shuffled).contract == first
    assert first["detection_id"].startswith("det-")


def test_demo_battery_window_alone_is_fault(engine):
    req = _demo()
    req["window_end"] = "2026-12-01T10:03:00Z"               # רק 10:00–10:03
    out = _analyze(engine, req)
    assert out.contract["verdict"] == "fault" and out.contract["components"] == ["pk-01"]
