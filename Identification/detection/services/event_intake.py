"""שער הכניסה: בדיקת תקינות, המרה ל-UTC, הסרת כפילויות, סינון לחלון ומיון לפי זמן.

אירוע פגום לא מפיל את הבקשה: הוא נפסל ונרשם בדוח, וה-reason יציין זאת.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from engine.models import Event
from utils.time_utils import TimeParseError, parse_time


@dataclass
class IntakeReport:
    received: int = 0
    accepted: int = 0
    rejected: list[dict] = field(default_factory=list)          # {"index", "event_id", "reason"}
    duplicates: list[str] = field(default_factory=list)
    conflicting_duplicates: list[str] = field(default_factory=list)
    out_of_window: list[str] = field(default_factory=list)
    unknown_event_types: dict[str, int] = field(default_factory=dict)
    unknown_components: dict[str, int] = field(default_factory=dict)
    unknown_sources: dict[str, int] = field(default_factory=dict)
    assumed_utc: int = 0

    def notes(self) -> list[str]:
        """משפטים קצרים לשדה reason."""
        out = []
        if self.rejected:
            out.append(f"{len(self.rejected)} אירועים נפסלו (שדות חובה חסרים/זמן לא תקין)")
        if self.duplicates:
            out.append(f"{len(self.duplicates)} אירועים כפולים הוסרו")
        if self.conflicting_duplicates:
            out.append(f"event_id כפול עם תוכן שונה: {', '.join(self.conflicting_duplicates[:3])}")
        if self.out_of_window:
            out.append(f"{len(self.out_of_window)} אירועים מחוץ לחלון לא נותחו")
        if self.unknown_event_types:
            out.append("סוגי אירוע לא מוכרים: " + ", ".join(sorted(self.unknown_event_types)))
        if self.unknown_components:
            out.append("רכיבים שלא קיימים ב-assets: " + ", ".join(sorted(self.unknown_components)))
        if self.assumed_utc:
            out.append(f"{self.assumed_utc} זמנים ללא אזור זמן – הונח UTC")
        return out

    def to_dict(self) -> dict:
        return {
            "received": self.received, "accepted": self.accepted,
            "rejected": self.rejected, "duplicates": self.duplicates,
            "conflicting_duplicates": self.conflicting_duplicates,
            "out_of_window": self.out_of_window,
            "unknown_event_types": self.unknown_event_types,
            "unknown_components": self.unknown_components,
            "unknown_sources": self.unknown_sources,
            "assumed_utc": self.assumed_utc,
        }


def _bump(counter: dict, key: str) -> None:
    counter[key] = counter.get(key, 0) + 1


def _validate(raw, index: int) -> tuple[Event | None, str | None, bool]:
    """בודק אירוע בודד. מחזיר (Event, None, assumed_utc) או (None, סיבה, False)."""
    if not isinstance(raw, dict):
        return None, "האירוע אינו אובייקט JSON", False
    for key in ("event_id", "time", "source", "event_type"):
        value = raw.get(key)
        if not isinstance(value, str) or not value.strip():
            return None, f"שדה חובה חסר או ריק: {key}", False
    for key in ("component_id", "actor"):
        if raw.get(key) is not None and not isinstance(raw.get(key), str):
            return None, f"{key} חייב להיות מחרוזת או null", False
    details = raw.get("details")
    if details is None:
        details = {}
    if not isinstance(details, dict):
        return None, "details חייב להיות אובייקט", False
    try:
        when, assumed = parse_time(raw["time"])
    except TimeParseError as exc:
        return None, str(exc), False
    severity = raw.get("severity") or details.get("severity")
    tags = raw.get("tags") if isinstance(raw.get("tags"), list) else []
    details = {k: v for k, v in details.items() if k not in ("severity", "generator_event_id")}
    event = Event(event_id=raw["event_id"].strip(), time=when, source=raw["source"].strip(),
                  component_id=raw.get("component_id"), event_type=raw["event_type"].strip(),
                  actor=raw.get("actor"), details=dict(details),
                  severity=severity if isinstance(severity, str) else None, tags=[str(t) for t in tags])
    return event, None, assumed


# שמות שדות כפי שה-Generator שלנו (gen/event_generators.py) כותב אותם בלוג ה-key=value, והשם שהמנועים מצפים לו.
# ממלאים רק שדה חסר: אם ה-Parser כבר שולח את השם הקנוני – הוא קובע.
_DETAIL_ALIASES = {
    "NETWORK": {"src": "src_ip", "dst": "dst_ip", "bytes": "bytes_sent"},
    "CONTENT_CHANGE": {"old": "old_text", "new": "new_text"},
    "PRIORITY_REQUEST": {"ambulance_id": "vehicle_id", "result": "request_status"},
}
# gen מדווח על תקלת וידאו ב-STATUS כ-stream=lag, בלי שדה status
_STREAM_STATUS = {"lag": "degraded", "degraded": "degraded", "down": "down", "offline": "down"}


def _normalize(event: Event, graph) -> None:
    """מתאים אירוע מהפורמט של gen+parser לשמות שהמנועים קוראים. משנה את האירוע במקום."""
    d = event.details
    # actor=mgmt-01 בלוג הגולמי: אם ה-Parser השאיר אותו ב-details – מעלים לשדה העליון
    if event.actor is None and isinstance(d.get("actor"), str) and d["actor"]:
        event.actor = d["actor"]
    for old, new in _DETAIL_ALIASES.get(event.event_type, {}).items():
        if old in d and d.get(new) is None:
            d[new] = d[old]
    if event.event_type == "NETWORK":
        # כיוון התקשורת לפי IP: gen רושם את האירוע על הרכיב המקבל (mgmt-01) עם src=IP של השולח
        for ip_key, comp_key in (("src_ip", "src_component"), ("dst_ip", "dst_component")):
            if d.get(comp_key) is None and isinstance(d.get(ip_key), str):
                comp = graph.component_by_ip(d[ip_key])
                if comp:
                    d[comp_key] = comp
    if event.event_type == "HEALTH" and d.get("metric") is None and "cpu" in d:
        d["metric"], d["value"] = "cpu_pct", d["cpu"]
    if event.event_type in ("STATUS", "HEALTH") and d.get("status") is None:
        mapped = _STREAM_STATUS.get(str(d.get("stream", "")).lower())
        if mapped:
            d["status"] = mapped


def prepare(window_start: datetime, window_end: datetime, raw_events: list,
            graph, known_event_types: set[str], known_sources: set[str]) -> tuple[list[Event], IntakeReport]:
    """מכין את האירועים לניתוח. window_start/window_end כבר UTC."""
    report = IntakeReport(received=len(raw_events or []))
    by_id: dict[str, Event] = {}
    kept: list[Event] = []

    for index, raw in enumerate(raw_events or []):
        event, reason, assumed = _validate(raw, index)
        if event is None:
            event_id = raw.get("event_id") if isinstance(raw, dict) else None
            report.rejected.append({"index": index, "event_id": event_id, "reason": reason})
            continue
        report.assumed_utc += int(assumed)
        _normalize(event, graph)

        if event.event_id in by_id:                      # כפילות: שומרים את הראשון
            report.duplicates.append(event.event_id)
            first = by_id[event.event_id]
            if (first.time, first.component_id, first.event_type, first.details) != \
                    (event.time, event.component_id, event.event_type, event.details):
                report.conflicting_duplicates.append(event.event_id)
            continue
        by_id[event.event_id] = event

        if not (window_start <= event.time <= window_end):
            report.out_of_window.append(event.event_id)
            continue

        if event.event_type not in known_event_types:     # נשמר, מטופל כ"לא מוכר"
            _bump(report.unknown_event_types, event.event_type)
        if event.source not in known_sources:
            _bump(report.unknown_sources, event.source)
        if event.component_id is not None and not graph.exists(event.component_id):
            _bump(report.unknown_components, event.component_id)
        kept.append(event)

    kept.sort(key=lambda e: (e.time, e.event_id))       # סדר כרונולוגי גם אם הגיעו הפוך
    report.accepted = len(kept)
    return kept, report
