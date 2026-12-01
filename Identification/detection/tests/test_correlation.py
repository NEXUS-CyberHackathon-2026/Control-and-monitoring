"""בדיקות מנוע הקורלציה."""
from engine.models import Kind
from tests.helpers import categories, ev, failures, run, to_events


def corr(engine, raw):
    return engine.correlation.run(to_events(engine, raw))


def test_brute_force_threshold(engine):
    assert "brute_force" not in categories(corr(engine, failures("mgmt-01", 4)))
    assert "brute_force" in categories(corr(engine, failures("mgmt-01", 5)))


def test_failures_of_different_users_not_mixed(engine):
    raw = failures("mgmt-01", 3, user="alice") + failures("mgmt-01", 3, user="bob", start_minute=6)
    assert "brute_force" not in categories(corr(engine, raw))


def test_login_after_failures(engine):
    raw = failures("mgmt-01", 5) + [ev("10:05:50", "LOGIN", "mgmt-01", user="admin")]
    res = corr(engine, raw)
    login = [f for f in res.findings if f.category == "suspicious_login"]
    assert login and login[0].kind == Kind.ATTACK_INDICATOR


def test_login_too_late_is_not_linked(engine):
    raw = failures("mgmt-01", 5, start_minute=0) + [ev("10:15:00", "LOGIN", "mgmt-01", user="admin")]
    out = engine.analyze("2026-12-01T10:00:00Z", "2026-12-01T10:20:00Z", raw)
    assert "suspicious_login" not in [e["type"] for e in out.report["evidence"]]


def test_login_then_config_change_is_attack(engine):
    raw = failures("mgmt-01", 5) + [
        ev("10:05:50", "LOGIN", "mgmt-01", user="admin"),
        ev("10:06:30", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=45)]
    res = corr(engine, raw)
    assert "privileged_action_after_compromise" in categories(res)
    assert run(engine, raw).contract["verdict"] == "attack"


def test_unrelated_events_are_not_linked(engine):
    """כניסה חשודה ל-cam-01 + שינוי תקין של mgmt-01 ב-tc-01 – אסור לחבר."""
    raw = failures("cam-01", 5) + [
        ev("10:05:50", "LOGIN", "cam-01", user="admin"),
        ev("10:06:30", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=45)]
    res = corr(engine, raw)
    assert "privileged_action_after_compromise" not in categories(res)
    out = run(engine, raw)
    assert "tc-01" not in out.contract["components"]


def test_two_rules_same_component_keep_separate_state(engine):
    raw = failures("mgmt-01", 5) + [
        ev("10:06:00", "CONFIG_CHANGE", "mgmt-01", actor="mgmt-01", param="user_role", old="viewer", new="admin")]
    res = corr(engine, raw)
    assert categories(res).count("brute_force") == 1
    assert categories(res).count("privilege_change") == 1


def test_same_actor_on_multiple_components(engine):
    raw = [ev("10:06:00", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=40),
           ev("10:06:30", "CONTENT_CHANGE", "vms-01", actor="mgmt-01", new_text="שלום")]
    assert "multi_component_changes" in categories(corr(engine, raw))


def test_multiple_anomalies_in_window_combined(engine):
    raw = [ev("02:00:00", "LOGIN", "tc-01", user="x"),                                    # שעה חריגה
           ev("02:00:10", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="debug_mode", old=0, new=1),  # פקודה נדירה
           ev("02:00:20", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=1)]  # ערך חריג
    out = engine.analyze("2026-12-01T02:00:00Z", "2026-12-01T02:05:00Z", raw)
    combined = [f["category"] for f in out.report["analysis"]["correlation"]["findings"]]
    assert "multiple_anomalies" in combined
    assert out.contract["verdict"] == "normal"            # חריגות בלבד – לא מתקפה


def test_requests_are_isolated(engine):
    attack = failures("mgmt-01", 5) + [ev("10:05:50", "LOGIN", "mgmt-01", user="admin"),
                                       ev("10:06:30", "CONFIG_CHANGE", "tc-01", actor="mgmt-01",
                                          param="green_sec", old=30, new=2)]
    quiet = [ev("10:06:30", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=45)]
    before = run(engine, quiet).contract
    assert run(engine, attack).contract["verdict"] == "attack"
    after = run(engine, quiet).contract
    assert before == after and after["verdict"] == "normal"


def test_different_sources_on_same_component_are_linked(engine):
    raw = failures("mgmt-01", 5) + [
        ev("10:05:50", "LOGIN", "mgmt-01", user="admin"),
        ev("10:06:30", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=2),
        ev("10:07:00", "TRAFFIC_ALERT", "tc-01", source="waze", alert_type="JAM")]
    out = run(engine, raw)
    waze = [c for c in out.report["external_context"] if c["source"] == "waze"][0]
    assert waze["linked_to"] is not None and waze["link"] == "component"
