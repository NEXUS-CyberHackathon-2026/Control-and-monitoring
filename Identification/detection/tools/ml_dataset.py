"""בניית dataset מתויג לאימון/הערכה: מחולל → Parser (נרמול) → intake של הזיהוי → חלונות.

אותו מסלול בדיוק שאירוע עובר בייצור, כך שהמאפיינים באימון זהים למאפיינים בזמן אמת.
תווית חלון (כמו ב-gen_replay eval): attack אם יש בו אירוע תקיפה, אחרת fault אם יש תקלה, אחרת normal.
"""
from __future__ import annotations

import bisect
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

DETECTION_DIR = Path(__file__).resolve().parents[1]
ROOT_DIR = Path(__file__).resolve().parents[3]
for path in (DETECTION_DIR, ROOT_DIR / "gen", ROOT_DIR / "parser"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
WINDOW = timedelta(minutes=5)          # כמו detection_window_minutes בבקרה
PRIORITY = {"normal": 0, "fault": 1, "attack": 2}

# פרופילי סימולציה – גיוון: קצב תרחישים שונה, רק תקין, רק תקלות, רק תקיפות
PROFILES = {
    "default": {},
    "sparse": {"demo_scenario": False, "attack_scenario_probability": 0.0007,
               "fault_scenario_probability": 0.0015, "ambiguous_scenario_probability": 0.003},
    "normal_only": {"demo_scenario": False, "attack_scenario_probability": 0.0,
                    "fault_scenario_probability": 0.0, "ambiguous_scenario_probability": 0.006},
    "faults_only": {"demo_scenario": False, "attack_scenario_probability": 0.0,
                    "fault_scenario_probability": 0.006, "ambiguous_scenario_probability": 0.004},
    "attacks_only": {"demo_scenario": False, "attack_scenario_probability": 0.003,
                     "fault_scenario_probability": 0.0, "ambiguous_scenario_probability": 0.004},
}


@dataclass
class Window:
    start: datetime
    end: datetime
    events: list            # Event של מנוע הזיהוי
    label: str
    scenarios: set
    raw: list               # ה-dicts כפי שה-Parser מוציא (לבקשת /detect)


def simulate(seed: int, minutes: float, profile: str = "default"):
    """מחזיר (אירועים מנורמלים כ-dict, {event_id: (label, scenario)})."""
    from generator_config import Settings  # noqa: PLC0415
    from processing.catalog import Catalog  # noqa: PLC0415
    from processing.normalize import normalize  # noqa: PLC0415
    from simulator import Simulator  # noqa: PLC0415

    catalog = Catalog.default()
    simulator = Simulator(Settings(seed=seed, **PROFILES[profile]))
    parsed, labels = [], {}
    for second in range(int(minutes * 60)):
        for labeled in simulator.step(T0 + timedelta(seconds=second)):
            event = normalize(labeled.event.to_ingest_record(), catalog, event_id=labeled.event.event_id)
            parsed.append(event)
            labels[event["event_id"]] = (labeled.label, labeled.scenario)
    return parsed, labels


def windows(parsed: list, labels: dict, graph, policy: dict, step_seconds: int = 10):
    """חלונות של 5 דקות, כל step_seconds, מהדקה החמישית (חלון מלא) ועד הסוף."""
    from services.event_intake import prepare  # noqa: PLC0415

    if not parsed:
        return []
    start = min(e["time"] for e in parsed)
    end = max(e["time"] for e in parsed)
    as_dt = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00"))  # noqa: E731
    events, _ = prepare(as_dt(start), as_dt(end), parsed, graph, set(policy["known_event_types"]),
                        set(policy["known_sources"]))
    raw_by_id = {e["event_id"]: e for e in parsed}
    times = [e.time for e in events]
    out = []
    t = as_dt(start) + WINDOW
    while t <= as_dt(end):
        lo, hi = bisect.bisect_left(times, t - WINDOW), bisect.bisect_right(times, t)
        chunk = events[lo:hi]
        label, scenarios = "normal", set()
        for e in chunk:
            lab, scenario = labels[e.event_id]
            if PRIORITY[lab] > PRIORITY[label]:
                label = lab
            if lab != "normal" and scenario:
                scenarios.add(scenario.split("#")[0])
        out.append(Window(t - WINDOW, t, chunk, label, scenarios, [raw_by_id[e.event_id] for e in chunk]))
        t += timedelta(seconds=step_seconds)
    return out
