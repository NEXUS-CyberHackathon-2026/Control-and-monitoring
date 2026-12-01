"""בדיקות זיהוי תקלות והבחנה בין תקלה למתקפה."""
from engine.models import Kind
from tests.helpers import T, categories, ev, run, to_events
from utils.time_utils import parse_utc


def faults(engine, raw, start="10:00:00", end="10:10:00"):
    return engine.fault.run(to_events(engine, raw, start, end), parse_utc(T(start)), parse_utc(T(end)))


def test_camera_stopped_transmitting(engine):
    raw = [ev(f"10:0{i // 2}:{(i % 2) * 30:02d}", "HEALTH", "cam-01", status="up") for i in range(6)]  # עד 10:02:30
    res = faults(engine, raw)
    silent = [f for f in res.findings if f.category == "component_silent"]
    assert silent and silent[0].components == ["cam-01"]
    assert run(engine, raw, "10:00:00", "10:10:00").contract["verdict"] == "fault"


def test_silence_threshold_is_interval_times_factor(engine):
    # cam-01: 30 × 3 = 90 שניות. דיווח אחרון 10:08:31 → 89 שניות שתיקה → תקין; 10:08:29 → 91 → תקלה
    ok = [ev("10:08:00", "HEALTH", "cam-01", status="up"), ev("10:08:31", "HEALTH", "cam-01", status="up")]
    bad = [ev("10:08:00", "HEALTH", "cam-01", status="up"), ev("10:08:29", "HEALTH", "cam-01", status="up")]
    assert "component_silent" not in categories(faults(engine, ok))
    assert "component_silent" in categories(faults(engine, bad))


def test_window_too_short_for_silence_check(engine):
    res = faults(engine, [ev("10:00:10", "HEALTH", "pk-01", battery=80)], "10:00:00", "10:05:00")
    assert "component_silent" not in categories(res)
    assert any("pk-01" in n for n in res.notes)          # pk-01 צריך 600 שניות, החלון 300


def test_traffic_light_down_and_unresponsive(engine):
    assert "component_down" in categories(faults(engine, [ev("10:01:00", "STATUS", "tc-01", status="down")]))
    timeouts = [ev(f"10:01:{i * 10:02d}", "NETWORK", "mgmt-01", dst_component="tc-01", result="timeout")
                for i in range(3)]
    assert "component_unresponsive" in categories(faults(engine, timeouts))


def test_invalid_data(engine):
    raw = [ev("10:01:00", "HEALTH", "pk-01", battery="N/A"), ev("10:02:00", "HEALTH", "pk-01", metric="occupancy", value="??")]
    assert categories(faults(engine, raw)).count("invalid_data") == 2


def test_low_battery_threshold(engine):
    assert "low_battery" not in categories(faults(engine, [ev("10:01:00", "HEALTH", "pk-01", battery=15)]))
    assert "low_battery" in categories(faults(engine, [ev("10:01:00", "HEALTH", "pk-01", battery=14)]))


def test_error_burst_and_repeated_thresholds(engine):
    two = [ev(f"10:01:{i * 10:02d}", "STATUS", "vms-01", status="error", error_code="E_LED") for i in range(2)]
    three = [ev(f"10:01:{i * 10:02d}", "STATUS", "vms-01", status="error", error_code="E_LED") for i in range(3)]
    assert "error_burst" not in categories(faults(engine, two))
    assert "error_burst" in categories(faults(engine, three))
    assert "repeated_fault" not in categories(faults(engine, two[:1]))
    assert "repeated_fault" in categories(faults(engine, two))


def test_shared_dependency_is_fault_not_attack(engine):
    raw = [ev("10:01:00", "STATUS", "mgmt-01", status="down"), ev("10:01:10", "STATUS", "cam-01", status="down"),
           ev("10:01:20", "STATUS", "vms-01", status="down")]
    res = faults(engine, raw)
    shared = [f for f in res.findings if f.category == "shared_dependency_fault"]
    assert shared and shared[0].components[0] == "mgmt-01"
    out = run(engine, raw, "10:00:00", "10:10:00")
    assert out.contract["verdict"] == "fault" and out.report["severity"] == "high"


def test_failure_after_unauthorized_change_is_attack_indicator(engine):
    raw = [ev("10:01:00", "CONFIG_CHANGE", "tc-01", actor="cam-01", param="mode", old="auto", new="off"),
           ev("10:02:00", "STATUS", "tc-01", status="down")]
    res = faults(engine, raw)
    found = [f for f in res.findings if f.category == "failure_after_unauthorized_change"]
    assert found and found[0].kind == Kind.ATTACK_INDICATOR


def test_failure_after_authorized_change_stays_fault(engine):
    raw = [ev("10:01:00", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="mode", old="auto", new="night"),
           ev("10:02:00", "STATUS", "tc-01", status="down")]
    assert "failure_after_unauthorized_change" not in categories(faults(engine, raw))
    assert run(engine, raw, "10:00:00", "10:10:00").contract["verdict"] == "fault"
