"""בדיקות תנועה רוחבית."""
from engine.models import Kind
from tests.helpers import categories, ev, run, to_events


def net(time, src, dst=None, port=443, result="allowed", dst_ip=None, **kw):
    details = {"dst_port": port, "result": result, **kw}
    if dst:
        details["dst_component"] = dst
    if dst_ip:
        details["dst_ip"] = dst_ip
    return ev(time, "NETWORK", src, actor=src, **details)


def lateral(engine, raw):
    return engine.lateral.run(to_events(engine, raw))


def test_normal_management_traffic_has_no_findings(engine):
    res = lateral(engine, [net("10:01:00", "mgmt-01", "tc-01"), net("10:01:30", "tc-01", "mgmt-01")])
    assert res.findings == []


def test_new_destination_only_is_suspicious_not_attack(engine):
    raw = [net("10:01:00", "cam-01", dst_ip="203.0.113.9")]
    res = lateral(engine, raw)
    assert categories(res) == ["new_destination"] and res.findings[0].kind == Kind.SUSPICIOUS
    out = run(engine, raw)
    assert out.contract["verdict"] == "normal"
    assert out.report["status"] == "needs_review"          # האינדיקציה נשמרת, לא נמחקת
    assert out.contract["evidence"]


def test_unauthorized_access_to_traffic_controller(engine):
    res = lateral(engine, [net("10:01:00", "cam-01", "tc-01")])
    assert categories(res) == ["unauthorized_sensitive_access"]
    assert res.findings[0].kind == Kind.ATTACK_INDICATOR
    assert res.findings[0].components == ["cam-01", "tc-01"]


def test_fan_out_threshold(engine):
    below = [net(f"10:01:{i * 10:02d}", "cam-01", dst_ip=f"10.9.0.{i}") for i in range(3)]
    above = [net(f"10:01:{i * 10:02d}", "cam-01", dst_ip=f"10.9.0.{i}") for i in range(4)]
    assert "fan_out" not in categories(lateral(engine, below))
    assert "fan_out" in categories(lateral(engine, above))


def test_port_scan_threshold(engine):
    below = [net(f"10:01:{i * 5:02d}", "cam-01", "vms-01", port=1000 + i) for i in range(9)]
    above = [net(f"10:01:{i * 5:02d}", "cam-01", "vms-01", port=1000 + i) for i in range(10)]
    assert "port_scan" not in categories(lateral(engine, below))
    assert "port_scan" in categories(lateral(engine, above))


def test_repeated_denied_access(engine):
    raw = [net(f"10:02:{i * 10:02d}", "pk-01", "mgmt-01", result="denied") for i in range(3)]
    assert "repeated_denied_access" in categories(lateral(engine, raw))


def test_chain_camera_server_controller(engine):
    raw = [net("10:01:00", "cam-01", "mgmt-01", port=22), net("10:02:00", "mgmt-01", "tc-01", port=22)]
    res = lateral(engine, raw)
    chain = [f for f in res.findings if f.category == "lateral_chain"]
    assert chain and chain[0].components == ["cam-01", "mgmt-01", "tc-01"]


def test_chain_of_normal_traffic_is_not_flagged(engine):
    raw = [net("10:01:00", "cam-01", "mgmt-01", port=443), net("10:02:00", "mgmt-01", "tc-01", port=443)]
    assert "lateral_chain" not in categories(lateral(engine, raw))


def test_missing_destination_is_reported_not_guessed(engine):
    res = lateral(engine, [ev("10:01:00", "NETWORK", "cam-01", dst_port=80)])
    assert res.findings == [] and res.skipped


def test_camera_new_ip_then_traffic_controller_is_attack(engine):
    """מהטבלה: מצלמה מתקשרת עם IP חדש ולאחר מכן מנסה לגשת לרמזורים → attack."""
    raw = [net("10:01:00", "cam-01", dst_ip="203.0.113.9"), net("10:02:00", "cam-01", "tc-01")]
    out = run(engine, raw)
    assert out.contract["verdict"] == "attack"
    assert {"cam-01", "tc-01"} <= set(out.contract["components"])
