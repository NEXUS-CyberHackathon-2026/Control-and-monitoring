"""מבני הנתונים של המחולל: אירוע במבנה אחיד, אירוע עם תווית, תרחיש, ויצרן האירועים.

מבנה אחיד (נשמר ב-dataset):
    event_id, timestamp, received_at, source, component_id, event_type, severity, raw

מבנה שנשלח לבקרה (החוזה 01_raw_*.json – הבקרה דוחה שדות נוספים):
    {"source", "received_at", "raw"}
    city_system: raw = "<timestamp> <component_id> <EVENT_TYPE> key=value ..."
    police/mda/waze: raw = מילון
event_id ו-severity נכנסים לתוך raw (generator_event_id, severity) כדי שאפשר יהיה להתאים תוויות.
התווית (normal/fault/attack) לעולם לא נכנסת לאירוע.
"""
import random
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta

NORMAL, FAULT, ATTACK = "normal", "fault", "attack"
INFORMATIONAL, WARNING, ERROR, CRITICAL = "informational", "warning", "error", "critical"

# כמה זמן לוקח לכל מקור להגיע לבקרה (שניות, מינימום-מקסימום)
RECEIVE_DELAY_SECONDS = {"city_system": (0, 2), "police": (5, 60), "mda": (0, 1), "waze": (0, 5)}


# מקבלת זמן.
# מחזירה מחרוזת ISO-8601 ב-UTC בדיוק של שניות, כמו בחוזה ("2026-12-01T10:07:01Z").
def to_iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


# מקבלת ערך של שדה בלוג key=value.
# מחזירה אותו כטקסט: בוליאני כ-true/false, ושגיאה אם יש בו רווח (רווח שובר את הפרסור).
def format_log_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value)
    if " " in text:
        raise ValueError(f"log values must not contain spaces: {text!r}")
    return text


@dataclass
class GeneratedEvent:
    event_id: str
    timestamp: datetime
    received_at: datetime
    source: str
    component_id: str | None
    event_type: str
    severity: str
    raw: dict

    # לא מקבלת פרמטרים.
    # מחזירה את האירוע במבנה האחיד כמילון שאפשר לשמור כ-JSON (בלי תווית).
    def to_dict(self):
        return {"event_id": self.event_id, "timestamp": to_iso(self.timestamp),
                "received_at": to_iso(self.received_at), "source": self.source,
                "component_id": self.component_id, "event_type": self.event_type,
                "severity": self.severity, "raw": dict(self.raw)}

    # לא מקבלת פרמטרים.
    # מחזירה את הרשומה הגולמית שנשלחת ל-POST /ingest של הבקרה, לפי החוזה 01_raw_*.json.
    def to_ingest_record(self):
        tracking = {"generator_event_id": self.event_id, "severity": self.severity}
        if self.source == "city_system":
            fields = {**tracking, **self.raw}
            pairs = " ".join(f"{key}={format_log_value(value)}" for key, value in fields.items()
                             if value is not None)
            raw = f"{to_iso(self.timestamp)} {self.component_id} {self.event_type} {pairs}"
        elif self.source == "police":
            raw = {"report_time": to_iso(self.timestamp), **self.raw, **tracking}
        else:
            raw = {**self.raw, **tracking}
        return {"source": self.source, "received_at": to_iso(self.received_at), "raw": raw}


@dataclass
class LabeledEvent:
    event: GeneratedEvent
    label: str                      # normal / fault / attack
    scenario: str | None = None     # שם התרחיש ומספרו, למשל "camera_lateral_movement#3"

    # לא מקבלת פרמטרים.
    # מחזירה את השורה שנכתבת לקובץ התוויות (נפרד מהאירוע עצמו).
    def to_label_record(self):
        return {"event_id": self.event.event_id, "label": self.label, "scenario": self.scenario}


# מקבלת אירוע.
# מחזירה אותו עם התווית normal (פעילות תקינה, גם אם היא נראית חשודה).
def normal(event):
    return LabeledEvent(event, NORMAL)


# מקבלת אירוע.
# מחזירה אותו עם התווית fault (תקלה טכנית, כולל ההתאוששות ממנה).
def fault(event):
    return LabeledEvent(event, FAULT)


# מקבלת אירוע.
# מחזירה אותו עם התווית attack (פעולה זדונית או תוצאה ישירה שלה).
def attack(event):
    return LabeledEvent(event, ATTACK)


@dataclass
class ScenarioContext:
    """מה שתרחיש צריך: יצרן האירועים, מצב העיר, מחולל המספרים האקראיים וההגדרות."""
    factory: "EventFactory"
    city: object
    rng: random.Random
    settings: object


@dataclass
class Scenario:
    """תרחיש של כמה אירועים קשורים לאורך זמן.

    run(context) היא פונקציית generator שמחזירה (yield) אחד משניים:
      - מספר: כמה שניות לחכות עד הצעד הבא
      - רשימה של LabeledEvent: אירועים שקורים עכשיו
    components: הרכיבים שהתרחיש משנה את מצבם. תרחיש חדש לא יתחיל על רכיב תפוס,
    כדי שלא יהיו סתירות (למשל רכיב "כבוי" ו"תקין" באותו זמן).
    """
    name: str
    category: str
    components: list[str]
    run: Callable[[ScenarioContext], Iterator]


@dataclass
class EventFactory:
    """יוצר אירועים: נותן לכל אירוע מזהה ייחודי, זמן התרחשות וזמן קבלה."""
    rng: random.Random
    clock: datetime | None = None   # "עכשיו" של הסימולציה – הסימולטור מעדכן אותו
    created_count: int = field(default=0)

    # מקבלת מקור, רכיב, סוג אירוע, חומרה ושדות ספציפיים (שדה עם None לא נשמר).
    # מחזירה GeneratedEvent חדש בזמן הנוכחי של הסימולציה.
    def create(self, source, component_id, event_type, severity, **raw_fields):
        self.created_count += 1
        low, high = RECEIVE_DELAY_SECONDS[source]
        delay = timedelta(seconds=self.rng.randint(low, high))
        raw = {key: value for key, value in raw_fields.items() if value is not None}
        return GeneratedEvent(event_id=f"gen-{self.created_count:07d}", timestamp=self.clock,
                              received_at=self.clock + delay, source=source, component_id=component_id,
                              event_type=event_type, severity=severity, raw=raw)

    # מקבלת רכיב, סוג אירוע, חומרה ושדות.
    # מחזירה אירוע של מערכת העירייה (city_system).
    def city_event(self, component_id, event_type, severity, **raw_fields):
        return self.create("city_system", component_id, event_type, severity, **raw_fields)
