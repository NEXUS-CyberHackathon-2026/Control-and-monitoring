"""בדיקות זיהוי חריגות ולמידת baseline."""
import copy

from engine.anomaly_detection import AnomalyDetector
from services.baseline_manager import Baseline, learn_baseline
from tests.helpers import T, categories, ev, run, to_events

WINDOW = 300.0   # 5 דקות


def anomalies(engine, raw, detector=None):
    return (detector or engine.anomaly).run(to_events(engine, raw), WINDOW)


def test_traffic_volume_anomaly(engine):
    # baseline של cam-01: 500,000 בתים לדקה. 3,000,000 בתים ב-5 דקות = 600,000 לדקה → תקין
    normal = [ev("10:01:00", "NETWORK", "cam-01", dst_component="mgmt-01", bytes_sent=3_000_000, bytes_received=0)]
    # 9,000,000 לדקה = פי 18 → חריג
    big = [ev("10:01:00", "NETWORK", "cam-01", dst_component="mgmt-01", bytes_sent=45_000_000, bytes_received=0)]
    assert "traffic_volume_anomaly" not in categories(anomalies(engine, normal))
    assert "traffic_volume_anomaly" in categories(anomalies(engine, big))


def test_zscore_used_when_enough_samples(engine):
    data = copy.deepcopy(engine.baseline.data)
    data["components"]["cam-01"]["metrics"] = {"bytes_per_min": {"mean": 500_000, "std": 50_000, "n": 30}}
    det = AnomalyDetector(engine.graph, Baseline(data, engine.graph), engine.rules.section("anomaly"))
    below = [ev("10:01:00", "NETWORK", "cam-01", dst_component="mgmt-01", bytes_sent=3_200_000)]  # 640k → z=2.8
    above = [ev("10:01:00", "NETWORK", "cam-01", dst_component="mgmt-01", bytes_sent=3_300_000)]  # 660k → z=3.2
    assert "traffic_volume_anomaly" not in categories(anomalies(engine, below, det))
    res = anomalies(engine, above, det)
    assert "traffic_volume_anomaly" in categories(res) and "z-score" in res.findings[0].description


def test_login_frequency_anomaly(engine):
    raw = [ev(f"10:0{i}:00", "LOGIN", "tc-01", user="op") for i in range(4)]
    assert "login_frequency_anomaly" in categories(anomalies(engine, raw))


def test_sensor_value_out_of_range(engine):
    raw = [ev("10:01:00", "HEALTH", "pk-01", metric="occupancy", value=7)]
    assert "sensor_value_anomaly" in categories(anomalies(engine, raw))
    ok = [ev("10:01:00", "HEALTH", "pk-01", metric="occupancy", value=1)]
    assert "sensor_value_anomaly" not in categories(anomalies(engine, ok))


def test_report_rate_too_high(engine):
    raw = [ev(f"10:0{i // 6}:{(i % 6) * 10:02d}", "HEALTH", "vms-01", status="up") for i in range(18)]
    assert "report_rate_anomaly" in categories(anomalies(engine, raw))


def test_off_hours_activity(engine):
    assert "off_hours_activity" in categories(anomalies(engine, [ev("02:10:00", "LOGIN", "mgmt-01", user="a")]))
    assert "off_hours_activity" not in categories(anomalies(engine, [ev("10:10:00", "LOGIN", "mgmt-01", user="a")]))


def test_error_rate_increase(engine):
    raw = [ev(f"10:0{i}:00", "STATUS", "tc-01", status="error", error_code="E1") for i in range(4)]
    assert "error_rate_anomaly" in categories(anomalies(engine, raw))


def test_rare_command_and_config_value(engine):
    raw = [ev("10:01:00", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="debug_mode", old=0, new=1),
           ev("10:02:00", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=2)]
    cats = categories(anomalies(engine, raw))
    assert "rare_command" in cats and "config_value_out_of_range" in cats


def test_new_port(engine):
    raw = [ev("10:01:00", "NETWORK", "vms-01", dst_component="mgmt-01", dst_port=4444)]
    assert "new_port" in categories(anomalies(engine, raw))


def test_anomaly_alone_is_not_attack(engine):
    raw = [ev("10:01:00", "HEALTH", "pk-01", metric="occupancy", value=7)]
    assert run(engine, raw).contract["verdict"] == "normal"


def test_learn_baseline_from_normal_windows(engine):
    windows = []
    for w in range(12):
        windows.append({"window_start": T("10:00:00"), "window_end": T("10:05:00"), "events": [
            ev("10:01:00", "NETWORK", "cam-01", dst_component="mgmt-01", dst_port=443,
               bytes_sent=2_000_000 + w * 10_000, bytes_received=0),
            ev("10:02:00", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="red_sec", old=30, new=31)]})
    learned = learn_baseline(windows, engine.graph, engine.baseline.data)
    stats = learned["components"]["cam-01"]["metrics"]["bytes_per_min"]
    assert stats["n"] == 12 and stats["std"] > 0
    assert learned["components"]["cam-01"]["known_ports"] == [443]
    assert learned["components"]["tc-01"]["known_config_params"] == ["red_sec"]
    assert learned["_meta"]["source"] == "learned"
