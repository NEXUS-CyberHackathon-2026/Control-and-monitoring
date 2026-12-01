"""בדיקות קליטה: תקינות, UTC, מיון, כפילויות, ערכים לא מוכרים, ביצועים."""
import random
import time

import pytest

from engine.detection_engine import WindowError
from services.event_intake import prepare
from tests.helpers import T, ev, run
from utils.time_utils import parse_utc


def _prepare(engine, raw, start="10:00:00", end="10:09:00"):
    return prepare(parse_utc(T(start)), parse_utc(T(end)), raw, engine.graph,
                   engine.known_event_types, engine.known_sources)


def test_empty_request_is_normal_but_not_confident(engine):
    out = run(engine, [])
    assert out.contract["verdict"] == "normal"
    assert out.contract["evidence"] == [] and out.contract["components"] == []
    assert out.contract["confidence"] == 0.5          # אין נתונים ≠ הוכחה שהכל תקין
    assert out.report["status"] == "no_data"


def test_missing_required_fields_are_rejected_not_crashing(engine):
    raw = [{"time": T("10:01:00"), "source": "city_system", "event_type": "LOGIN"},   # אין event_id
           {"event_id": "x1", "source": "city_system", "event_type": "LOGIN"},        # אין time
           ev("10:02:00", "HEALTH", "tc-01", status="up")]
    events, report = _prepare(engine, raw)
    assert len(events) == 1 and len(report.rejected) == 2
    out = run(engine, raw)
    assert "2 אירועים נפסלו" in out.contract["reason"]


def test_invalid_time_rejected(engine):
    events, report = _prepare(engine, [ev("10:01:00", "LOGIN", "mgmt-01") | {"time": "not-a-time"}])
    assert events == [] and "זמן לא תקין" in report.rejected[0]["reason"]


def test_reverse_order_is_sorted(engine):
    raw = [ev("10:03:00", "HEALTH", "tc-01", event_id="c"), ev("10:01:00", "HEALTH", "tc-01", event_id="a"),
           ev("10:02:00", "HEALTH", "tc-01", event_id="b")]
    events, _ = _prepare(engine, raw)
    assert [e.event_id for e in events] == ["a", "b", "c"]


def test_duplicates_removed_and_conflicts_flagged(engine):
    a = ev("10:01:00", "HEALTH", "tc-01", event_id="dup", status="up")
    b = dict(a)
    c = ev("10:02:00", "HEALTH", "tc-01", event_id="dup", status="down")
    events, report = _prepare(engine, [a, b, c])
    assert len(events) == 1
    assert report.duplicates == ["dup", "dup"] and report.conflicting_duplicates == ["dup"]


def test_unknown_event_type_kept(engine):
    events, report = _prepare(engine, [ev("10:01:00", "FIRMWARE_UPDATE", "tc-01")])
    assert len(events) == 1 and report.unknown_event_types == {"FIRMWARE_UPDATE": 1}
    assert "FIRMWARE_UPDATE" in run(engine, [ev("10:01:00", "FIRMWARE_UPDATE", "tc-01")]).contract["reason"]


def test_unknown_component_kept_and_reported(engine):
    events, report = _prepare(engine, [ev("10:01:00", "HEALTH", "sensor-99")])
    assert len(events) == 1 and report.unknown_components == {"sensor-99": 1}


def test_out_of_window_not_analyzed(engine):
    events, report = _prepare(engine, [ev("11:00:00", "HEALTH", "tc-01", event_id="late")])
    assert events == [] and report.out_of_window == ["late"]


def test_timezone_offset_converted_to_utc(engine):
    raw = ev("10:01:00", "HEALTH", "tc-01") | {"time": "2026-12-01T12:01:00+02:00"}
    events, _ = _prepare(engine, [raw])
    assert events[0].time == parse_utc(T("10:01:00"))


def test_window_end_before_start(engine):
    with pytest.raises(WindowError):
        engine.analyze(T("10:09:00"), T("10:00:00"), [])


def test_performance_thousands_of_events(engine):
    rnd = random.Random(7)
    comps = ["tc-01", "cam-01", "vms-01", "pk-01", "prio-01", "mgmt-01"]
    raw = [ev(f"10:{rnd.randint(0, 8):02d}:{rnd.randint(0, 59):02d}", "HEALTH", rnd.choice(comps), status="up")
           for _ in range(5000)]
    started = time.perf_counter()
    out = run(engine, raw)
    elapsed = time.perf_counter() - started
    assert out.contract["verdict"] in ("normal", "fault", "attack")
    assert elapsed < 10, f"איטי מדי: {elapsed:.1f} שניות"
