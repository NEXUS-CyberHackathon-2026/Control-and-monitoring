"""ניהול ה-Baseline: איך נראית פעילות רגילה של כל רכיב.

שני תפקידים:
1. בזמן בקשה – קריאה בלבד מ-data/baseline_data.json (אין עדכון שמשפיע על בקשות אחרות).
2. "למידה" – בניית baseline חדש מחלונות של פעילות תקינה (למשל מה-Generator):
       python -m services.baseline_manager learn normal_windows.json data/baseline_data.json
   הלמידה סטטיסטית (ממוצע, סטיית תקן, ערכים מוכרים) – מוסברת וניתנת לבדיקה, בלי מודל חיצוני.
"""
from __future__ import annotations

import json
import math
import statistics
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from services.event_utils import as_number, destination_of, is_error_event

METRICS = ("events_per_min", "reports_per_min", "login_per_min", "bytes_per_min",
           "distinct_destinations", "errors_per_min")


def compute_component_metrics(events, window_seconds: float, graph) -> dict[str, dict[str, float | None]]:
    """מדדים לכל רכיב בחלון אחד. אותה פונקציה משמשת ללמידה ולזיהוי – כדי שההשוואה תהיה הוגנת."""
    minutes = max(window_seconds / 60.0, 1 / 60.0)
    per: dict[str, dict] = defaultdict(lambda: {"events": 0, "reports": 0, "logins": 0, "bytes": None,
                                                "dsts": set(), "has_dst": False, "errors": 0})
    for e in events:
        cid = e.component_id
        if not cid:
            continue
        m = per[cid]
        m["events"] += 1
        if e.event_type in ("STATUS", "HEALTH"):
            m["reports"] += 1
        if e.event_type in ("LOGIN", "LOGIN_FAILED"):
            m["logins"] += 1
        if is_error_event(e):
            m["errors"] += 1
        if e.event_type == "NETWORK":
            sent, recv = as_number(e.details.get("bytes_sent")), as_number(e.details.get("bytes_received"))
            if sent is not None or recv is not None:
                m["bytes"] = (m["bytes"] or 0) + (sent or 0) + (recv or 0)
            dst = destination_of(e, graph)
            if dst:
                m["dsts"].add(dst)
                m["has_dst"] = True
    out = {}
    for cid, m in per.items():
        out[cid] = {
            "events_per_min": m["events"] / minutes,
            "reports_per_min": m["reports"] / minutes,
            "login_per_min": m["logins"] / minutes,
            "bytes_per_min": None if m["bytes"] is None else m["bytes"] / minutes,
            "distinct_destinations": float(len(m["dsts"])) if m["has_dst"] else None,
            "errors_per_min": m["errors"] / minutes,
        }
    return out


@dataclass
class MetricCheck:
    anomalous: bool | None   # None = לא נבדק (אין baseline)
    detail: str


class Baseline:
    """גישה לקריאה בלבד לנתוני ה-baseline."""

    def __init__(self, data: dict, graph):
        self.data = data
        self.graph = graph

    @classmethod
    def from_file(cls, path: Path, graph) -> "Baseline":
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh), graph)

    def profile(self, cid: str | None) -> dict:
        """פרופיל רכיב = ברירות מחדל לפי סוג + ערכים ספציפיים לרכיב."""
        merged: dict = {}
        ctype = self.graph.type_of(cid)
        for source in (self.data.get("defaults_by_type", {}).get(ctype, {}),
                       self.data.get("components", {}).get(cid, {})):
            for key, value in source.items():
                if key == "metrics":
                    merged.setdefault("metrics", {}).update(value)
                else:
                    merged[key] = value
        return merged

    def metric_stats(self, cid: str, name: str) -> dict | None:
        return self.profile(cid).get("metrics", {}).get(name)

    def known(self, cid: str | None, key: str) -> set | None:
        """ערכים מוכרים (known_links/known_ports/...). None = לא הוגדר → אי אפשר לבדוק."""
        value = self.profile(cid).get(key)
        return None if value is None else set(value)

    def expected_interval(self, cid: str) -> float | None:
        return as_number(self.profile(cid).get("expected_report_interval_seconds"))

    def silence_factor(self, cid: str) -> float | None:
        return as_number(self.profile(cid).get("silence_factor"))

    def active_hours(self, cid: str) -> tuple[int, int] | None:
        hours = self.profile(cid).get("active_hours_utc")
        return (int(hours[0]), int(hours[1])) if hours else None

    def sensor_range(self, metric: str) -> tuple[float, float] | None:
        rng = self.data.get("sensor_ranges", {}).get(metric)
        return (float(rng[0]), float(rng[1])) if rng else None

    def config_range(self, param: str) -> tuple[float, float] | None:
        rng = self.data.get("config_ranges", {}).get(param)
        return (float(rng[0]), float(rng[1])) if rng else None


def evaluate_metric(value: float | None, stats: dict | None, z_threshold: float, ratio_fallback: float,
                    min_samples: int, min_absolute: float) -> MetricCheck:
    """בודק אם ערך חריג מול ה-baseline.

    - יש מספיק דגימות וסטיית תקן > 0 → z-score.
    - אחרת, יש ממוצע > 0 → יחס לממוצע (פי ratio_fallback).
    - אין baseline → לא נבדק.
    """
    if value is None:
        return MetricCheck(None, "אין נתון")
    if not stats:
        return MetricCheck(None, "אין baseline למדד")
    if value < min_absolute:
        return MetricCheck(False, f"ערך {value:.2f} מתחת למינימום לבדיקה")
    mean = float(stats.get("mean") or 0.0)
    std = float(stats.get("std") or 0.0)
    n = int(stats.get("n") or 0)
    if n >= min_samples and std > 0:
        z = (value - mean) / std
        return MetricCheck(z >= z_threshold, f"z-score={z:.1f} (ממוצע {mean:.2f}, ס\"ת {std:.2f})")
    if mean > 0:
        ratio = value / mean
        return MetricCheck(ratio >= ratio_fallback, f"פי {ratio:.1f} מהממוצע ({mean:.2f}); מעט דגימות – ללא z-score")
    return MetricCheck(None, "ממוצע baseline הוא 0 – אין בסיס להשוואה")


# ------------------------------------------------------------------ למידה
def learn_baseline(windows: list[dict], graph, base: dict | None = None) -> dict:
    """בונה baseline מחלונות של פעילות תקינה.

    windows: [{"window_start", "window_end", "events": [...]}, ...] – אותו פורמט כמו בקשת /detect.
    base: baseline קיים – נשמרים ממנו defaults_by_type, sensor_ranges, config_ranges.
    """
    from services.event_intake import prepare
    from utils.time_utils import parse_utc

    result = json.loads(json.dumps(base or {}))
    samples: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    known: dict[str, dict[str, set]] = defaultdict(lambda: defaultdict(set))
    hours: dict[str, list[int]] = defaultdict(list)
    gaps: dict[str, list[float]] = defaultdict(list)   # מרווחים בין דיווחי STATUS/HEALTH

    for window in windows:
        start, end = parse_utc(window["window_start"]), parse_utc(window["window_end"])
        events, _ = prepare(start, end, window.get("events", []), graph,
                            known_event_types=set(), known_sources=set())
        metrics = compute_component_metrics(events, (end - start).total_seconds(), graph)
        for cid in graph.assets:                               # רכיב בלי אירועים = 0, וזה מידע
            for name in METRICS:
                default = None if name in ("bytes_per_min", "distinct_destinations") else 0.0
                value = metrics.get(cid, {}).get(name, default)
                if value is not None:
                    samples[cid][name].append(value)
        last_report: dict[str, object] = {}
        for e in events:
            cid = e.component_id
            if not cid:
                continue
            if e.event_type in ("STATUS", "HEALTH"):
                if cid in last_report:
                    gaps[cid].append((e.time - last_report[cid]).total_seconds())
                last_report[cid] = e.time
            known[cid]["known_event_types"].add(e.event_type)
            hours[cid].append(e.time.hour)
            if e.event_type == "NETWORK":
                dst = destination_of(e, graph)
                if dst:
                    known[cid]["known_links"].add(dst)
                port = e.details.get("dst_port")
                if isinstance(port, int):
                    known[cid]["known_ports"].add(port)
            if e.event_type == "CONFIG_CHANGE" and e.details.get("param"):
                known[cid]["known_config_params"].add(e.details["param"])

    components = result.setdefault("components", {})
    for cid in graph.assets:
        comp = components.setdefault(cid, {})
        metrics_out = comp.setdefault("metrics", {})
        for name, values in samples[cid].items():
            metrics_out[name] = {"mean": round(statistics.fmean(values), 4),
                                 "std": round(statistics.pstdev(values), 4) if len(values) > 1 else 0.0,
                                 "n": len(values)}
        for key, values in known[cid].items():
            comp[key] = sorted(values)
        if hours[cid]:
            comp["observed_hours_utc"] = [min(hours[cid]), max(hours[cid]) + 1]
        if len(gaps[cid]) >= 10:
            # קצב דיווח צפוי = מרווח ממוצע. סף שתיקה = פי 1.5 מהמרווח הארוך ביותר שנצפה בפעילות תקינה,
            # כדי שמרווח אקראי רגיל לא ייחשב "רכיב שותק"
            mean_gap = max(statistics.fmean(gaps[cid]), 1.0)
            comp["expected_report_interval_seconds"] = round(mean_gap, 2)
            comp["silence_factor"] = max(3, math.ceil(1.5 * max(gaps[cid]) / mean_gap))
    result["_meta"] = {"source": "learned", "windows": len(windows)}
    return result


def main(argv: list[str]) -> int:
    """CLI: python -m services.baseline_manager learn <normal_windows.json> <out.json>"""
    if len(argv) != 4 or argv[1] != "learn":
        print("שימוש: python -m services.baseline_manager learn <normal_windows.json> <out.json>")
        return 2
    import config
    from services.component_graph import ComponentGraph
    graph = ComponentGraph.from_file(config.ASSETS_PATH)
    with open(argv[2], encoding="utf-8") as fh:
        windows = json.load(fh)
    base = json.loads(Path(config.BASELINE_PATH).read_text(encoding="utf-8"))
    learned = learn_baseline(windows, graph, base)
    Path(argv[3]).write_text(json.dumps(learned, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"נשמר baseline מ-{len(windows)} חלונות אל {argv[3]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
