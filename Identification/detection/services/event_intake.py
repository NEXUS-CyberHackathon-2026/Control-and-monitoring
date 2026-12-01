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
    event = Event(event_id=raw["event_id"].strip(), time=when, source=raw["source"].strip(),
                  component_id=raw.get("component_id"), event_type=raw["event_type"].strip(),
                  actor=raw.get("actor"), details=dict(details))
    return event, None, assumed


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
