"""מנגנון 3: זיהוי חריגות (Anomaly Detection).

משווה את הפעילות בחלון מול ה-baseline של כל רכיב (data/baseline_data.json).
שיטה: סטטיסטיקה מוסברת – z-score כשיש מספיק דגימות, יחס לממוצע כשאין, וטווחים קבועים.
למה לא מודל ML כבד: בהאקתון יש מעט נתונים, וכל החלטה צריכה להיות מוסברת ב-reason.
ה"למידה" נעשית ב-services/baseline_manager.py מחלונות של פעילות תקינה.

כל הממצאים כאן הם Kind.ANOMALY – הם לבדם לעולם לא יהפכו ל-attack.
"""
from __future__ import annotations

from collections import defaultdict

from engine.models import EngineResult, Event, Kind, make_finding
from services.baseline_manager import compute_component_metrics, evaluate_metric
from services.event_utils import as_number, destination_of

ENGINE = "anomaly_detection"

METRIC_TEXT = {
    "bytes_per_min": "נפח תקשורת (בתים לדקה)",
    "login_per_min": "תדירות התחברויות (לדקה)",
    "distinct_destinations": "מספר יעדי תקשורת",
    "errors_per_min": "קצב שגיאות (לדקה)",
}
METRIC_CATEGORY = {
    "bytes_per_min": "traffic_volume_anomaly",
    "login_per_min": "login_frequency_anomaly",
    "distinct_destinations": "destination_count_anomaly",
    "errors_per_min": "error_rate_anomaly",
}
METRIC_EVENTS = {
    "bytes_per_min": ("NETWORK",),
    "login_per_min": ("LOGIN", "LOGIN_FAILED"),
    "distinct_destinations": ("NETWORK",),
    "errors_per_min": ("STATUS", "HEALTH"),
}


class AnomalyDetector:
    def __init__(self, graph, baseline, config: dict):
        self.graph = graph
        self.baseline = baseline
        self.stats = config["statistics"]
        self.checks = config["checks"]

    def run(self, events: list[Event], window_seconds: float) -> EngineResult:
        result = EngineResult(ENGINE)
        by_comp: dict[str, list[Event]] = defaultdict(list)
        for e in events:
            if e.component_id and self.graph.exists(e.component_id):
                by_comp[e.component_id].append(e)
        metrics = compute_component_metrics(events, window_seconds, self.graph)

        self._metric_checks(by_comp, metrics, result)
        self._report_rate(by_comp, metrics, window_seconds, result)
        self._sensor_values(events, result)
        self._config_values(events, result)
        self._new_ports(events, result)
        self._off_hours(events, result)
        self._rare_commands(events, result)
        return result

    # ------------------------------------------------------------------
    def _metric_checks(self, by_comp, metrics, result: EngineResult) -> None:
        """נפח תקשורת, תדירות התחברויות, מספר יעדים, קצב שגיאות – מול ה-baseline."""
        missing_bytes = False
        for name in ("traffic_volume", "login_frequency", "destination_count", "error_rate"):
            cfg = self.checks[name]
            metric = cfg["metric"]
            result.checks_run.append(name)
            for cid, evs in by_comp.items():
                value = metrics.get(cid, {}).get(metric)
                if value is None:
                    if metric == "bytes_per_min" and any(e.event_type == "NETWORK" for e in evs):
                        missing_bytes = True
                    continue
                check = evaluate_metric(value, self.baseline.metric_stats(cid, metric),
                                        self.stats["z_threshold"], self.stats["ratio_fallback"],
                                        self.stats["min_samples"], cfg["min_absolute"])
                if check.anomalous:
                    related = [e for e in evs if e.event_type in METRIC_EVENTS[metric]] or evs
                    result.findings.append(make_finding(
                        ENGINE, name, Kind.ANOMALY, METRIC_CATEGORY[metric], cfg["weight"], related,
                        f"{METRIC_TEXT[metric]} חריג ב-{cid}: {value:.2f} – {check.detail}",
                        components=[cid]))
        if missing_bytes:
            result.skipped.append("אין bytes_sent/bytes_received – נפח תקשורת לא נבדק")

    def _report_rate(self, by_comp, metrics, window_seconds: float, result: EngineResult) -> None:
        """קצב דיווח גבוה מהצפוי (קצב נמוך/שתיקה – במנוע התקלות)."""
        cfg = self.checks["report_rate_high"]
        result.checks_run.append("report_rate_high")
        for cid, evs in by_comp.items():
            interval = self.baseline.expected_interval(cid)
            if not interval:
                continue
            expected_per_min = 60.0 / interval
            actual = metrics.get(cid, {}).get("reports_per_min", 0.0)
            reports = [e for e in evs if e.event_type in ("STATUS", "HEALTH")]
            if len(reports) >= 3 and actual >= expected_per_min * cfg["factor"]:
                result.findings.append(make_finding(
                    ENGINE, "report_rate_high", Kind.ANOMALY, "report_rate_anomaly", cfg["weight"], reports,
                    f"{cid} מדווח {actual:.1f} פעמים בדקה, צפוי {expected_per_min:.1f}",
                    components=[cid]))

    def _sensor_values(self, events, result: EngineResult) -> None:
        cfg = self.checks["sensor_value"]
        health = [e for e in events if e.event_type == "HEALTH"]
        if not health:
            return
        if all(e.details.get("metric") is None for e in health):
            result.skipped.append("אין metric/value באירועי HEALTH – ערכי חיישנים לא נבדקו")
            return
        result.checks_run.append("sensor_value")
        excluded = set(cfg.get("exclude_metrics") or [])
        for e in health:
            metric, value = e.details.get("metric"), as_number(e.details.get("value"))
            if not metric or metric in excluded or value is None:
                continue
            rng = self.baseline.sensor_range(metric)
            if rng and not (rng[0] <= value <= rng[1]):
                result.findings.append(make_finding(
                    ENGINE, "sensor_value", Kind.ANOMALY, "sensor_value_anomaly", cfg["weight"], [e],
                    f"ערך חיישן חריג ב-{e.component_id}: {metric}={value:g} (טווח תקין {rng[0]:g}–{rng[1]:g})"))

    def _config_values(self, events, result: EngineResult) -> None:
        cfg = self.checks["config_value"]
        result.checks_run.append("config_value")
        for e in events:
            if e.event_type != "CONFIG_CHANGE":
                continue
            param, new = e.details.get("param"), as_number(e.details.get("new"))
            rng = self.baseline.config_range(param) if param else None
            if rng and new is not None and not (rng[0] <= new <= rng[1]):
                result.findings.append(make_finding(
                    ENGINE, "config_value", Kind.ANOMALY, "config_value_out_of_range", cfg["weight"], [e],
                    f"ערך הגדרה חריג ב-{e.component_id}: {param} שונה מ-{e.details.get('old')} ל-{e.details.get('new')} "
                    f"(טווח תקין {rng[0]:g}–{rng[1]:g})", actor=e.actor))

    def _new_ports(self, events, result: EngineResult) -> None:
        cfg = self.checks["new_port"]
        flows = [e for e in events if e.event_type == "NETWORK" and as_number(e.details.get("dst_port")) is not None]
        if not flows:
            return
        result.checks_run.append("new_port")
        seen = set()
        for e in flows:
            src = e.component_id or e.actor
            port = int(as_number(e.details["dst_port"]))
            known = self.baseline.known(src, "known_ports")
            if known is None or port in known or (src, port) in seen:
                continue
            seen.add((src, port))
            dst = (destination_of(e, self.graph) or "?").replace("ip:", "")
            result.findings.append(make_finding(
                ENGINE, "new_port", Kind.ANOMALY, "new_port", cfg["weight"], [e],
                f"{src} משתמש בפורט {port} שלא נראה בעבר (יעד {dst})",
                components=[src] if self.graph.exists(src) else [], actor=src))

    def _off_hours(self, events, result: EngineResult) -> None:
        cfg = self.checks["off_hours"]
        result.checks_run.append("off_hours")
        types = set(cfg["event_types"])
        grouped: dict[str, list[Event]] = defaultdict(list)
        for e in events:
            if e.event_type not in types or not e.component_id:
                continue
            hours = self.baseline.active_hours(e.component_id)
            if hours and not (hours[0] <= e.time.hour < hours[1]):
                grouped[e.component_id].append(e)
        for cid, evs in grouped.items():
            hours = self.baseline.active_hours(cid)
            result.findings.append(make_finding(
                ENGINE, "off_hours", Kind.ANOMALY, "off_hours_activity", cfg["weight"], evs,
                f"{len(evs)} פעולות ב-{cid} מחוץ לשעות הפעילות ({hours[0]:02d}:00–{hours[1]:02d}:00 UTC)",
                components=[cid]))

    def _rare_commands(self, events, result: EngineResult) -> None:
        cfg = self.checks["rare_command"]
        result.checks_run.append("rare_command")
        for e in events:
            if e.event_type != "CONFIG_CHANGE" or not e.details.get("param"):
                continue
            known = self.baseline.known(e.component_id, "known_config_params")
            if known is not None and e.details["param"] not in known:
                result.findings.append(make_finding(
                    ENGINE, "rare_command", Kind.ANOMALY, "rare_command", cfg["weight"], [e],
                    f"פקודה לא אופיינית ב-{e.component_id}: שינוי {e.details['param']} שלא נראה בעבר",
                    actor=e.actor))
