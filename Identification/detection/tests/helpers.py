"""כלי עזר לבדיקות: יצירת אירועים מנורמלים והרצת המנוע."""
from __future__ import annotations

import shutil
from pathlib import Path

import config
from engine.detection_engine import DetectionEngine
from services.event_intake import prepare
from utils.time_utils import parse_utc

DAY = "2026-12-01"


def T(hms: str) -> str:
    """'10:05:00' → '2026-12-01T10:05:00Z'"""
    return f"{DAY}T{hms}Z"


_counter = [0]


def ev(time: str, event_type: str, component_id: str | None = None, source: str = "city_system",
       actor: str | None = None, event_id: str | None = None, **details) -> dict:
    """יוצר אירוע מנורמל לפי החוזה. time בפורמט HH:MM:SS."""
    _counter[0] += 1
    return {"event_id": event_id or f"t-{_counter[0]:06d}", "time": T(time), "source": source,
            "component_id": component_id, "event_type": event_type, "actor": actor, "details": details}


def run(engine: DetectionEngine, events: list, start: str = "10:00:00", end: str = "10:09:00"):
    return engine.analyze(T(start), T(end), events)


def to_events(engine: DetectionEngine, raw: list, start: str = "00:00:00", end: str = "23:59:59"):
    """אירועים גולמיים (dict) → Event אחרי intake, להרצת מנוע בודד."""
    events, _ = prepare(parse_utc(T(start)), parse_utc(T(end)), raw, engine.graph,
                        engine.known_event_types, engine.known_sources)
    return events


def categories(result) -> list[str]:
    return [f.category for f in result.findings]


def copy_config(tmp_path: Path) -> tuple[Path, Path]:
    """עותק של rules/ ושל baseline כדי לשנות ספים בבדיקה בלי לגעת בקבצים האמיתיים."""
    rules = tmp_path / "rules"
    shutil.copytree(config.RULES_DIR, rules)
    baseline = tmp_path / "baseline_data.json"
    shutil.copy(Path(__file__).parent / "fixtures" / "baseline_manual.json", baseline)
    return rules, baseline


def failures(component: str, count: int, start_minute: int = 5, user: str = "admin", step: int = 8) -> list:
    return [ev(f"10:{start_minute:02d}:{i * step:02d}", "LOGIN_FAILED", component, user=user, src_ip="192.168.50.77")
            for i in range(count)]
