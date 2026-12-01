"""אירועים בפורמט שה-Generator שלנו (gen/gen.py) כותב, אחרי parse פשוט של key=value.

gen משתמש בשמות שונים מהמסמך: src/dst/bytes ב-NETWORK, old/new ב-CONTENT_CHANGE,
stream=lag במקום status, cpu במקום metric/value – וה-intake מתאים אותם.
"""
from services.event_intake import prepare
from tests.helpers import T, ev, failures, run
from utils.time_utils import parse_utc


def _prepare(engine, raw):
    events, _ = prepare(parse_utc(T("10:00:00")), parse_utc(T("10:09:00")), raw, engine.graph,
                        engine.known_event_types, engine.known_sources)
    return {e.event_id: e for e in events}


def test_gen_field_names_are_mapped(live_engine):
    raw = [
        ev("10:01:00", "NETWORK", "mgmt-01", event_id="n1", src="10.1.0.11", dst="10.0.0.5", bytes=900),
        ev("10:01:10", "CONTENT_CHANGE", "vms-01", event_id="c1", actor="mgmt-01", old="DRIVE_SAFE", new="ROAD_CLOSED"),
        ev("10:01:20", "STATUS", "cam-01", event_id="s1", stream="lag", fps=3),
        ev("10:01:30", "HEALTH", "tc-01", event_id="h1", status="ok", cpu=22),
    ]
    raw[1]["details"]["actor"] = raw[1].pop("actor") or "mgmt-01"   # actor נשאר ב-details
    raw[1]["actor"] = None
    e = _prepare(live_engine, raw)
    assert e["n1"].details["src_component"] == "tc-01"
    assert e["n1"].details["dst_component"] == "mgmt-01"
    assert e["n1"].details["bytes_sent"] == 900
    assert e["n1"].get("origin") == "tc-01"                   # השולח הוא tc-01, לא mgmt-01
    assert e["c1"].actor == "mgmt-01"
    assert e["c1"].details["new_text"] == "ROAD_CLOSED"
    assert e["s1"].details["status"] == "degraded"
    assert (e["h1"].details["metric"], e["h1"].details["value"]) == ("cpu_pct", 22)


def test_canonical_names_from_parser_win(live_engine):
    raw = [ev("10:01:00", "NETWORK", "mgmt-01", event_id="n1", src="10.1.0.11",
              src_ip="10.2.0.21", dst_component="vms-01")]
    e = _prepare(live_engine, raw)["n1"]
    assert e.details["src_ip"] == "10.2.0.21" and e.details["src_component"] == "cam-01"
    assert e.details["dst_component"] == "vms-01"


def test_routine_traffic_to_mgmt_is_not_compromise_evidence(live_engine):
    """תעבורה רגילה שנרשמת על mgmt-01 (כמקבל) אחרי התחברות חשודה – לא ראיה לתקיפה."""
    routine = [ev(f"10:06:{s:02d}", "NETWORK", "mgmt-01", event_id=f"r{s}", src="10.1.0.11", dst="10.0.0.5", bytes=500)
               for s in (10, 20, 30)]
    login = ev("10:05:50", "LOGIN", "mgmt-01", user="admin", src_ip="185.220.101.7", result="success")
    out = run(live_engine, failures("mgmt-01", 5) + [login] + routine)
    assert not {"r10", "r20", "r30"} & set(out.contract["evidence"])
    cats = [g["type"] for g in out.report["evidence"]]
    assert "communication_after_compromise" not in cats


def test_gen_attack_scenario_is_attack(live_engine):
    """התרחיש של gen: 5 כישלונות + התחברות מ-IP חיצוני, ואז mgmt-01 משנה את tc-01 ו-vms-01."""
    login = ev("10:05:50", "LOGIN", "mgmt-01", user="admin", src_ip="185.220.101.7", result="success")
    changes = [
        ev("10:07:01", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", event_id="cfg", param="green_sec", old=30, new=2),
        ev("10:07:01", "CONTENT_CHANGE", "vms-01", actor="mgmt-01", event_id="txt", old="DRIVE_SAFE", new="ROAD_CLOSED"),
    ]
    out = run(live_engine, failures("mgmt-01", 5) + [login] + changes)
    assert out.contract["verdict"] == "attack"
    assert {"mgmt-01", "tc-01", "vms-01"} <= set(out.contract["components"])
    assert {"cfg", "txt"} <= set(out.contract["evidence"])
