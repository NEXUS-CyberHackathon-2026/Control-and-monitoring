"""שינוי ערך ב-YAML או ב-baseline משנה את התוצאה – בלי לשנות קוד."""
import json

import pytest
import yaml

from engine.detection_engine import DetectionEngine
from services.rule_loader import RuleError, RuleSet
from tests.helpers import copy_config, ev, failures, run, to_events

import config


def _engine(rules, baseline):
    return DetectionEngine.from_config(config.ASSETS_PATH, baseline, rules)


def _edit_yaml(path, change):
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")


def test_brute_force_threshold_from_yaml(tmp_path, engine):
    rules, baseline = copy_config(tmp_path)
    raw = failures("mgmt-01", 3) + [ev("10:05:50", "LOGIN", "mgmt-01", user="admin")]
    before = engine.correlation.run(to_events(engine, raw))
    assert "brute_force" not in [f.category for f in before.findings]       # 3 < 5

    def lower(d):
        d["rules"][0]["threshold"] = 3
    _edit_yaml(rules / "correlation.yaml", lower)
    out = run(_engine(rules, baseline), raw)
    assert any(f["category"] == "brute_force" for f in out.report["analysis"]["correlation"]["findings"])


def test_battery_threshold_from_yaml(tmp_path):
    rules, baseline = copy_config(tmp_path)
    raw = [ev("10:01:00", "HEALTH", "pk-01", battery=20)]
    assert run(_engine(rules, baseline), raw).contract["verdict"] == "normal"
    _edit_yaml(rules / "faults.yaml", lambda d: d["low_battery"].update(threshold_pct=25))
    assert run(_engine(rules, baseline), raw).contract["verdict"] == "fault"


def test_config_range_from_baseline(tmp_path):
    rules, baseline = copy_config(tmp_path)
    raw = [ev("10:01:00", "CONFIG_CHANGE", "tc-01", actor="mgmt-01", param="green_sec", old=30, new=9)]
    before = run(_engine(rules, baseline), raw).report["evidence"]
    data = json.loads(baseline.read_text(encoding="utf-8"))
    data["config_ranges"]["green_sec"] = [5, 120]
    baseline.write_text(json.dumps(data), encoding="utf-8")
    after = run(_engine(rules, baseline), raw).report["evidence"]
    assert before and not after


def test_broken_rule_fails_at_startup(tmp_path):
    rules, _ = copy_config(tmp_path)
    _edit_yaml(rules / "correlation.yaml", lambda d: d["rules"][0].pop("group_by"))
    with pytest.raises(RuleError, match="group_by"):
        RuleSet(rules)


def test_new_rule_without_code_change(tmp_path):
    rules, baseline = copy_config(tmp_path)

    def add(d):
        d["rules"].append({"rule_id": "sign_text_change", "type": "single", "description": "שינוי שלט",
                           "match": {"event_type": "CONTENT_CHANGE"}, "finding_kind": "suspicious",
                           "category": "sign_change", "weight": 0.2, "explanation": "שינוי תוכן ב-{component}"})
    _edit_yaml(rules / "correlation.yaml", add)
    out = run(_engine(rules, baseline), [ev("10:01:00", "CONTENT_CHANGE", "vms-01", actor="mgmt-01", new_text="x")])
    assert any(f["category"] == "sign_change" for f in out.report["analysis"]["correlation"]["findings"])
