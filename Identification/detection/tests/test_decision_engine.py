"""בדיקות Decision Engine."""
from datetime import datetime, timezone

from engine.decision_engine import noisy_or
from engine.models import Kind, Finding
from tests.helpers import ev, failures, run

NOW = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)


def F(category, kind, weight, triggers, comp="tc-01"):
    return Finding(engine="t", rule_id=category, kind=kind, category=category, weight=weight,
                   components=[comp], event_ids=triggers, first_time=NOW, last_time=NOW,
                   description=category, trigger_event_ids=triggers)


def test_noisy_or():
    assert noisy_or([]) == 0
    assert round(noisy_or([0.5, 0.5]), 2) == 0.75


def test_findings_sharing_events_are_one_evidence(engine):
    groups = engine.decision.group_evidence([
        F("brute_force", Kind.SUSPICIOUS, 0.4, ["e1", "e2"]),
        F("login_frequency_anomaly", Kind.ANOMALY, 0.25, ["e2"]),
        F("port_scan", Kind.ATTACK_INDICATOR, 0.7, ["e9"], comp="cam-01")])
    assert len(groups) == 2


def test_single_anomaly_is_not_attack(engine):
    out = run(engine, [ev("10:01:00", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=2)])
    assert out.contract["verdict"] == "normal"


def test_fault_without_attack_evidence_is_fault(engine):
    out = run(engine, [ev("10:01:00", "STATUS", "cam-01", status="down")])
    assert out.contract["verdict"] == "fault" and out.contract["components"] == ["cam-01"]


def test_single_attack_indicator_without_support_is_review_not_attack(engine):
    out = run(engine, [ev("10:01:00", "NETWORK", "cam-01", actor="cam-01", dst_component="tc-01", dst_port=443)])
    assert out.contract["verdict"] == "normal" and out.report["status"] == "needs_review"
    assert out.contract["evidence"]                                  # האינדיקציה נשמרת


def test_related_evidence_is_attack(engine):
    raw = failures("mgmt-01", 5) + [ev("10:05:50", "LOGIN", "mgmt-01", user="admin"),
                                    ev("10:06:30", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=45)]
    assert run(engine, raw).contract["verdict"] == "attack"


def test_privilege_escalation_after_abnormal_login_is_attack(engine):
    """מהטבלה: משתמש מתחבר באופן חריג ומנסה להסלים הרשאות → attack."""
    raw = failures("mgmt-01", 5) + [
        ev("10:05:50", "LOGIN", "mgmt-01", user="admin"),
        ev("10:06:10", "CONFIG_CHANGE", "mgmt-01", actor="mgmt-01", param="user_role", old="viewer", new="admin")]
    out = run(engine, raw)
    assert out.contract["verdict"] == "attack"
    found = [f["category"] for f in out.report["analysis"]["correlation"]["findings"]]
    assert "privilege_change" in found and "privileged_action_after_compromise" in found


def test_multiple_incidents_in_one_window_no_information_lost(engine):
    raw = failures("mgmt-01", 5) + [
        ev("10:05:50", "LOGIN", "mgmt-01", user="admin"),
        ev("10:06:30", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=2),
        ev("10:01:00", "HEALTH", "pk-01", event_id="bat", battery=5)]
    out = run(engine, raw)
    assert out.contract["verdict"] == "attack"
    assert "bat" not in out.contract["evidence"]                       # לא מערבבים
    assert "pk-01" in out.contract["reason"]                           # אבל לא מאבדים
    assert out.report["other_incidents"][0]["verdict"] == "fault"


def test_confidence_depends_on_evidence_strength(engine):
    two = failures("mgmt-01", 5) + [ev("10:05:50", "LOGIN", "mgmt-01", user="admin"),
                                    ev("10:06:30", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=45)]
    three = two + [ev("10:06:00", "NETWORK", "mgmt-01", actor="mgmt-01", dst_component="tc-01", dst_port=22)]
    c2, c3 = run(engine, two).contract["confidence"], run(engine, three).contract["confidence"]
    assert 0 < c2 < c3 <= 1


def test_severity_separate_from_confidence(engine):
    out = run(engine, [ev("10:01:00", "HEALTH", "pk-01", battery=5)])
    assert out.contract["verdict"] == "fault"
    assert out.report["severity"] == "low" and out.contract["confidence"] >= 0.7
