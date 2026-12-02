"""מבני הנתונים הפנימיים של מנוע הזיהוי.

Event   – אירוע מנורמל אחרי בדיקת תקינות (הזמן כבר datetime ב-UTC).
Finding – ממצא אחד של מנוע. כל המנועים מחזירים ממצאים באותו מבנה.
Cluster – קבוצת ממצאים קשורים (אירוע אבטחה/תקלה מועמד).
ContextItem – דיווח חיצוני (Waze/משטרה/מד"א/עירייה) וההשפעה שלו על הניתוח.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable


class Kind:
    """סוגי ממצאים."""
    ANOMALY = "anomaly"                    # חריגה סטטיסטית – לבד אף פעם לא מתקפה
    FAULT = "fault"                        # תקלה טכנית
    SUSPICIOUS = "suspicious"              # חשוד, דורש חיזוק
    ATTACK_INDICATOR = "attack_indicator"  # אינדיקטור התקפי
    ALL = (ANOMALY, FAULT, SUSPICIOUS, ATTACK_INDICATOR)
    # סדר חוזק – משמש כשמאחדים כמה ממצאים לראיה אחת
    PRIORITY = {ATTACK_INDICATOR: 3, SUSPICIOUS: 2, FAULT: 1, ANOMALY: 0}


def unique(items: Iterable) -> list:
    """מסיר כפילויות ו-None ושומר על הסדר."""
    seen, out = set(), []
    for item in items:
        if item is not None and item not in seen:
            seen.add(item)
            out.append(item)
    return out


@dataclass
class Event:
    event_id: str
    time: datetime
    source: str
    component_id: str | None
    event_type: str
    actor: str | None
    details: dict[str, Any] = field(default_factory=dict)
    # העשרה מה-Parser (event_examples.json): חומרת המקור ותגיות. לא חובה.
    severity: str | None = None
    tags: list[str] = field(default_factory=list)

    def get(self, path: str):
        """מחזיר ערך לפי נתיב: 'component_id' או 'details.user'. שדה חסר → None.

        'origin' = מי יזם את האירוע: details.src_component, אחרת component_id, אחרת actor.
        """
        if path == "origin":
            src = self.details.get("src_component")
            return (src if isinstance(src, str) and src else None) or self.component_id or self.actor
        if path.startswith("details."):
            return self.details.get(path[len("details."):])
        if path in ("event_id", "source", "component_id", "event_type", "actor", "time", "severity"):
            return getattr(self, path)
        return None


@dataclass
class Finding:
    engine: str             # איזה מנוע מצא
    rule_id: str            # איזה חוק/בדיקה
    kind: str               # Kind.*
    category: str           # סוג הראיה: brute_force, port_scan, low_battery...
    weight: float           # 0..1 – כמה הממצא חזק
    components: list[str]   # רכיבים מעורבים (רק מתוך assets)
    event_ids: list[str]    # כל האירועים שתומכים בממצא
    first_time: datetime
    last_time: datetime
    description: str        # הסבר בעברית
    actor: str | None = None
    # האירועים ה"חדשים" שהממצא מביא. שני ממצאים שחולקים אירוע טריגר
    # לא ייחשבו שתי ראיות עצמאיות.
    trigger_event_ids: list[str] = field(default_factory=list)

    def __post_init__(self):
        self.components = unique(self.components)
        self.event_ids = unique(self.event_ids)
        self.trigger_event_ids = unique(self.trigger_event_ids) or list(self.event_ids)
        self.weight = max(0.0, min(1.0, float(self.weight)))


def make_finding(engine: str, rule_id: str, kind: str, category: str, weight: float,
                 events: list[Event], description: str, components: list[str] | None = None,
                 actor: str | None = None, trigger_events: list[Event] | None = None) -> Finding:
    """בונה Finding מרשימת אירועים (זמנים ומזהים מחושבים אוטומטית)."""
    events = sorted(events, key=lambda e: (e.time, e.event_id))
    comps = components if components is not None else [e.component_id for e in events]
    triggers = trigger_events if trigger_events is not None else events
    return Finding(engine=engine, rule_id=rule_id, kind=kind, category=category, weight=weight,
                   components=comps, event_ids=[e.event_id for e in events],
                   first_time=events[0].time, last_time=events[-1].time,
                   description=description, actor=actor,
                   trigger_event_ids=[e.event_id for e in triggers])


@dataclass
class EngineResult:
    """מה שכל מנוע מחזיר."""
    engine: str
    findings: list[Finding] = field(default_factory=list)
    checks_run: list[str] = field(default_factory=list)   # אילו בדיקות בוצעו
    skipped: list[str] = field(default_factory=list)      # בדיקות שלא בוצעו בגלל מידע חסר
    notes: list[str] = field(default_factory=list)        # הערות מידע (לא חוסר)


@dataclass
class ContextItem:
    """דיווח חיצוני ותפקידו בניתוח."""
    event: Event
    role: str               # explanation / corroboration / impact / legitimate / info
    description: str
    cluster_id: str | None = None
    link: str | None = None  # component / neighbor / time
    weight: float = 0.0      # רלוונטי רק ל-corroboration


@dataclass
class Cluster:
    """קבוצת ממצאים קשורים – אירוע מועמד אחד."""
    cluster_id: str
    findings: list[Finding]
    context: list[ContextItem] = field(default_factory=list)

    @property
    def components(self) -> list[str]:
        ordered = sorted(self.findings, key=lambda f: f.first_time)
        return unique(c for f in ordered for c in f.components)

    @property
    def actors(self) -> list[str]:
        return unique(f.actor for f in self.findings)

    @property
    def first_time(self) -> datetime:
        return min(f.first_time for f in self.findings)

    @property
    def last_time(self) -> datetime:
        return max(f.last_time for f in self.findings)

    @property
    def event_ids(self) -> list[str]:
        return unique(e for f in self.findings for e in f.event_ids)

    def has_kind(self, kind: str) -> bool:
        return any(f.kind == kind for f in self.findings)
