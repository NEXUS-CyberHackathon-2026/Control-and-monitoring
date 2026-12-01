"""זיהוי תקלות טכניות (Fault Detection).

מבחין בין תקלה לבין מתקפה:
- רכיב down / סוללה חלשה / שגיאות חוזרות בלי פעילות חשודה → fault.
- כמה רכיבים נופלים יחד ולרכיב האב המשותף שלהם יש תקלה → fault משותף (לא מתקפה).
- רכיב נופל אחרי שינוי הגדרות מ-actor לא מורשה → attack_indicator (עובר ל-Decision Engine).
החישובים לפי זמני האירועים והחלון – לא לפי שעון המחשב.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from engine.models import EngineResult, Event, Finding, Kind, make_finding
from services.event_utils import as_number, destination_of, find_burst, is_error_event, lower_str

ENGINE = "fault_detection"


class FaultDetector:
    def __init__(self, graph, baseline, config: dict):
        self.graph = graph
        self.baseline = baseline
        self.cfg = config
        st = config["statuses"]
        self.down = set(st["down"])
        self.degraded = set(st["degraded"])
        self.error = set(st["error"])

    def run(self, events: list[Event], window_start: datetime, window_end: datetime) -> EngineResult:
        result = EngineResult(ENGINE)
        reports = [e for e in events if e.event_type in ("STATUS", "HEALTH") and self.graph.exists(e.component_id)]
        if reports and all(e.details.get("status") is None for e in reports):
            result.skipped.append("אין שדה status באירועי STATUS/HEALTH – זיהוי down מתבסס רק על שתיקה")

        failed: dict[str, list[Event]] = defaultdict(list)   # רכיב → אירועי הכשל שלו
        self._status(reports, result, failed)
        self._battery_and_invalid(reports, result)
        self._error_burst(reports, result)
        self._repeated(reports, result)
        self._unresponsive(events, result, failed)
        self._silence(events, window_start, window_end, result, failed)
        self._shared_dependency(result, failed)
        self._failure_after_change(events, result, failed)
        return result

    # ------------------------------------------------------------------
    def _status(self, reports, result, failed) -> None:
        result.checks_run.append("component_status")
        for cid, evs in _by_component(reports).items():
            down = [e for e in evs if lower_str(e.details.get("status")) in self.down]
            degraded = [e for e in evs if lower_str(e.details.get("status")) in self.degraded]
            if down:
                failed[cid] += down
                c = self.cfg["component_down"]
                result.findings.append(make_finding(
                    ENGINE, "component_down", Kind.FAULT, "component_down", c["weight"], down,
                    f"{cid} מדווח שהוא לא פעיל ({down[0].details.get('status')})", components=[cid]))
            elif degraded:
                c = self.cfg["component_degraded"]
                result.findings.append(make_finding(
                    ENGINE, "component_degraded", Kind.FAULT, "component_degraded", c["weight"], degraded,
                    f"{cid} מדווח על פעולה חלקית (degraded)", components=[cid]))

    def _battery_and_invalid(self, reports, result) -> None:
        result.checks_run += ["low_battery", "invalid_data"]
        low_cfg, inv_cfg = self.cfg["low_battery"], self.cfg["invalid_data"]
        for e in reports:
            raw = e.details.get("battery")
            if raw is None and e.details.get("metric") == "battery":
                raw = e.details.get("value")
            if raw is not None:
                battery = as_number(raw)
                if battery is None or not 0 <= battery <= 100:
                    result.findings.append(make_finding(
                        ENGINE, "invalid_data", Kind.FAULT, "invalid_data", inv_cfg["weight"], [e],
                        f"נתון סוללה לא תקין מ-{e.component_id}: {raw!r}"))
                elif battery < low_cfg["threshold_pct"]:
                    result.findings.append(make_finding(
                        ENGINE, "low_battery", Kind.FAULT, "low_battery", low_cfg["weight"], [e],
                        f"סוללה חלשה ב-{e.component_id}: {battery:g}% (סף {low_cfg['threshold_pct']}%)"))
            if e.details.get("metric") is not None and "value" in e.details \
                    and as_number(e.details.get("value")) is None:
                result.findings.append(make_finding(
                    ENGINE, "invalid_data", Kind.FAULT, "invalid_data", inv_cfg["weight"], [e],
                    f"ערך לא מספרי מ-{e.component_id}: {e.details.get('metric')}={e.details.get('value')!r}"))

    def _error_burst(self, reports, result) -> None:
        c = self.cfg["error_burst"]
        result.checks_run.append("error_burst")
        statuses = self.down | self.error
        for cid, evs in _by_component(reports).items():
            errors = [e for e in evs if is_error_event(e, statuses)]
            hit = find_burst(errors, c["window_seconds"], c["threshold"])
            if hit:
                burst, _ = hit
                result.findings.append(make_finding(
                    ENGINE, "error_burst", Kind.FAULT, "error_burst", c["weight"], burst,
                    f"{len(burst)} אירועי שגיאה ב-{cid} בתוך {c['window_seconds']} שניות", components=[cid]))

    def _repeated(self, reports, result) -> None:
        c = self.cfg["repeated_fault"]
        result.checks_run.append("repeated_fault")
        statuses = self.down | self.error
        groups: dict[tuple, list[Event]] = defaultdict(list)
        for e in reports:
            if is_error_event(e, statuses):
                kind = e.details.get("error_code") or lower_str(e.details.get("status")) or "error"
                groups[(e.component_id, kind)].append(e)
        for (cid, kind), evs in groups.items():
            if len(evs) >= c["threshold"]:
                result.findings.append(make_finding(
                    ENGINE, "repeated_fault", Kind.FAULT, "repeated_fault", c["weight"], evs,
                    f"אותה תקלה ({kind}) חזרה {len(evs)} פעמים ב-{cid}", components=[cid]))

    def _unresponsive(self, events, result, failed) -> None:
        c = self.cfg["unresponsive"]
        timeouts = set(c["timeout_results"])
        by_target: dict[str, list[Event]] = defaultdict(list)
        for e in events:
            if e.event_type == "NETWORK" and lower_str(e.details.get("result")) in timeouts:
                dst = destination_of(e, self.graph)
                if self.graph.exists(dst):
                    by_target[dst].append(e)
        result.checks_run.append("unresponsive")
        for cid, evs in by_target.items():
            hit = find_burst(evs, c["window_seconds"], c["threshold"])
            if hit:
                burst, _ = hit
                failed[cid] += burst
                result.findings.append(make_finding(
                    ENGINE, "unresponsive", Kind.FAULT, "component_unresponsive", c["weight"], burst,
                    f"{cid} לא מגיב: {len(burst)} ניסיונות תקשורת אליו הסתיימו ב-timeout", components=[cid]))

    def _silence(self, events, window_start, window_end, result, failed) -> None:
        """רכיב ששתק יותר מ-interval × silence_factor."""
        c = self.cfg["silence"]
        if not c["enabled"]:
            return
        window_len = (window_end - window_start).total_seconds()
        by_comp = _by_component([e for e in events if self.graph.exists(e.component_id)])
        too_short = []
        result.checks_run.append("silence")
        for cid in self.graph.assets:
            interval, factor = self.baseline.expected_interval(cid), self.baseline.silence_factor(cid)
            if not interval or not factor:
                continue
            limit = interval * factor
            if window_len < limit:
                too_short.append(f"{cid} ({limit:.0f} ש')")
                continue
            evs = by_comp.get(cid, [])
            reports = [e for e in evs if e.event_type in ("STATUS", "HEALTH")]
            if not evs:
                if c["assume_periodic_reporting"]:
                    result.findings.append(_silent_finding(cid, window_start, window_end, limit, c, failed, None))
                continue
            if len(reports) < c["min_reports_for_pattern"] and not c["assume_periodic_reporting"]:
                continue
            last = evs[-1]
            gap = (window_end - last.time).total_seconds()
            if gap > limit:
                result.findings.append(_silent_finding(cid, last.time, window_end, limit, c, failed, last))
        if too_short:
            result.notes.append("החלון קצר מדי לבדיקת שתיקה עבור: " + ", ".join(too_short))

    def _shared_dependency(self, result, failed) -> None:
        c = self.cfg["shared_dependency"]
        result.checks_run.append("shared_dependency")
        children: dict[str, list[str]] = defaultdict(list)
        for cid in failed:
            for parent in self.graph.depends_on(cid):
                children[parent].append(cid)
        for parent, kids in children.items():
            if len(kids) >= c["min_children"] and parent in failed:
                evs = failed[parent] + [e for k in kids for e in failed[k]]
                text = f"תקלה משותפת: {', '.join(sorted(kids))} נפלו יחד עם רכיב האב {parent} שהם תלויים בו"
                if not evs:   # כולם שתקו כל החלון – אין אירוע לצטט
                    continue
                result.findings.append(make_finding(
                    ENGINE, "shared_dependency", Kind.FAULT, "shared_dependency_fault", c["weight"], evs,
                    text, components=[parent] + sorted(kids)))

    def _failure_after_change(self, events, result, failed) -> None:
        c = self.cfg["failure_after_unauthorized_change"]
        result.checks_run.append("failure_after_unauthorized_change")
        changes = [e for e in events if e.event_type in self.graph.privileged_event_types]
        for cid, fails in failed.items():
            if not fails:
                continue
            first_fail = min(fails, key=lambda e: e.time)
            for ch in changes:
                if ch.component_id != cid or ch.time > first_fail.time:
                    continue
                if (first_fail.time - ch.time).total_seconds() > c["max_gap_seconds"]:
                    continue
                if ch.actor and self.graph.is_authorized(ch.actor, cid):
                    continue
                who = ch.actor or "actor לא ידוע"
                result.findings.append(make_finding(
                    ENGINE, "failure_after_unauthorized_change", Kind.ATTACK_INDICATOR,
                    "failure_after_unauthorized_change", c["weight"], [ch, first_fail],
                    f"{cid} נפל אחרי שינוי {ch.details.get('param') or ch.event_type} על ידי {who}, שאינו מורשה",
                    components=[cid] + ([ch.actor] if self.graph.exists(ch.actor) else []), actor=ch.actor,
                    trigger_events=[ch]))
                break


def _by_component(events: list[Event]) -> dict[str, list[Event]]:
    out: dict[str, list[Event]] = defaultdict(list)
    for e in sorted(events, key=lambda e: e.time):
        if e.component_id:
            out[e.component_id].append(e)
    return out


def _silent_finding(cid, since, until, limit, cfg, failed, last_event):
    seconds = (until - since).total_seconds()
    ids = [last_event.event_id] if last_event else []
    if last_event:
        failed[cid].append(last_event)
    else:
        failed.setdefault(cid, [])
    text = (f"{cid} הפסיק לשדר: אין אירועים {seconds:.0f} שניות (מעל {limit:.0f}) "
            f"{'מאז האירוע האחרון' if last_event else 'בכל החלון'}")
    return Finding(engine=ENGINE, rule_id="silence", kind=Kind.FAULT, category="component_silent",
                   weight=cfg["weight"], components=[cid], event_ids=ids, first_time=since, last_time=until,
                   description=text, trigger_event_ids=ids or [f"silence:{cid}"])
