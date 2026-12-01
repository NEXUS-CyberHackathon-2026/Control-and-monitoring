"""טעינת קובצי החוקים והספים (rules/*.yaml) ובדיקה שהם תקינים.

חוק שבור נתפס כבר בהפעלת השרת, ולא באמצע הדמו.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from engine.models import Kind

RULE_FILES = ("policy", "lateral_movement", "correlation", "anomaly", "faults", "context", "decision")
EVENT_RULE_TYPES = {"single", "threshold", "aggregation", "sequence"}
FINDING_RULE_TYPES = {"finding_threshold", "finding_sequence"}

_COMMON = ("rule_id", "type", "description", "finding_kind", "category", "weight", "explanation")
_REQUIRED = {
    "single": ("match",),
    "threshold": ("match", "group_by", "threshold", "window_seconds"),
    "aggregation": ("match", "group_by", "distinct", "threshold", "window_seconds"),
    "sequence": ("steps", "link", "max_gap_seconds"),
    "finding_threshold": ("kinds", "threshold", "window_seconds"),
    "finding_sequence": ("first_categories", "then_categories", "max_gap_seconds"),
}


class RuleError(ValueError):
    """קובץ חוקים לא תקין."""


def load_yaml(path: Path) -> dict:
    if not path.exists():
        raise RuleError(f"קובץ חוקים חסר: {path}")
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise RuleError(f"{path.name}: התוכן חייב להיות מילון (key: value)")
    return data


def _validate_rule(rule: dict, allowed_types: set, where: str) -> None:
    rid = rule.get("rule_id", "<ללא rule_id>")
    for key in _COMMON:
        if key not in rule:
            raise RuleError(f"{where}: לחוק {rid} חסר השדה '{key}'")
    if rule["type"] not in allowed_types:
        raise RuleError(f"{where}: לחוק {rid} סוג לא מוכר '{rule['type']}'")
    for key in _REQUIRED[rule["type"]]:
        if key not in rule:
            raise RuleError(f"{where}: לחוק {rid} (type={rule['type']}) חסר השדה '{key}'")
    if rule["finding_kind"] not in Kind.ALL:
        raise RuleError(f"{where}: לחוק {rid} finding_kind לא תקין '{rule['finding_kind']}'")
    if not 0 <= float(rule["weight"]) <= 1:
        raise RuleError(f"{where}: לחוק {rid} weight חייב להיות בין 0 ל-1")


class RuleSet:
    """כל הספים והחוקים, טעונים לקריאה בלבד."""

    def __init__(self, rules_dir: Path):
        self.rules_dir = Path(rules_dir)
        self.files = {name: load_yaml(self.rules_dir / f"{name}.yaml") for name in RULE_FILES}
        corr = self.files["correlation"]
        self.event_rules: list[dict] = corr.get("rules") or []
        self.finding_rules: list[dict] = corr.get("finding_rules") or []
        self._validate()

    def _validate(self) -> None:
        seen: set[str] = set()
        for rule in self.event_rules:
            _validate_rule(rule, EVENT_RULE_TYPES, "correlation.yaml/rules")
            if rule["rule_id"] in seen:
                raise RuleError(f"correlation.yaml: rule_id כפול '{rule['rule_id']}'")
            if rule["type"] == "sequence":
                steps = rule["steps"]
                if len(steps) < 2:
                    raise RuleError(f"correlation.yaml: לחוק {rule['rule_id']} צריך לפחות 2 שלבים")
                first = steps[0]
                if "rule" in first and first["rule"] not in seen:
                    raise RuleError(f"correlation.yaml: חוק {rule['rule_id']} מפנה לחוק "
                                    f"'{first['rule']}' שלא הוגדר לפניו")
                if any("match" not in s for s in steps[1:]):
                    raise RuleError(f"correlation.yaml: בחוק {rule['rule_id']} שלבים 2+ חייבים 'match'")
            seen.add(rule["rule_id"])
        for rule in self.finding_rules:
            _validate_rule(rule, FINDING_RULE_TYPES, "correlation.yaml/finding_rules")
            if rule["rule_id"] in seen:
                raise RuleError(f"correlation.yaml: rule_id כפול '{rule['rule_id']}'")
            seen.add(rule["rule_id"])

    def section(self, file: str) -> dict:
        return self.files[file]
