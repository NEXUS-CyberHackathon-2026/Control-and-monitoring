"""פונקציות עזר קטנות שכמה מנועים משתמשים בהן (כדי לא לשכפל קוד)."""
from __future__ import annotations

from collections import Counter
from typing import Callable, Sequence

ERROR_STATUSES = {"error", "down", "offline", "not_responding", "unreachable"}


def as_number(value) -> float | None:
    """ממיר ערך למספר. לא מספר → None (בלי לקרוס)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def lower_str(value) -> str | None:
    return value.lower() if isinstance(value, str) else None


def source_of(event) -> str | None:
    """מי יזם את התקשורת: src_component (ממופה מ-src_ip), אחרת הרכיב של האירוע, ואם אין – ה-actor."""
    return event.get("origin")


def destination_of(event, graph) -> str | None:
    """לאן התקשורת הלכה: dst_component, או רכיב שממופה מ-dst_ip, או 'ip:x.x.x.x'."""
    dst = event.details.get("dst_component")
    if isinstance(dst, str) and dst:
        return dst
    ip = event.details.get("dst_ip")
    if isinstance(ip, str) and ip:
        return graph.component_by_ip(ip) or f"ip:{ip}"
    return None


def is_error_event(event, error_statuses=ERROR_STATUSES) -> bool:
    """אירוע STATUS/HEALTH שמדווח על שגיאה."""
    if event.event_type not in ("STATUS", "HEALTH"):
        return False
    if lower_str(event.details.get("status")) in error_statuses:
        return True
    if event.details.get("error_code"):
        return True
    count = as_number(event.details.get("error_count"))
    return bool(count and count > 0)


def find_burst(items: Sequence, window_seconds: float, threshold: int,
               distinct: Callable | None = None):
    """מחפש את הרצף הראשון שבו בתוך window_seconds יש לפחות threshold פריטים.

    distinct=None → סופרים פריטים. distinct=פונקציה → סופרים ערכים שונים (למשל פורטים).
    החלון זז לפי זמן האירועים (sliding window), לא לפי שעון המחשב.
    מחזיר (burst, trigger) או None. trigger = הפריט שבו עברנו את הסף.
    """
    items = sorted(items, key=lambda x: x.time)
    counts: Counter = Counter()
    left = 0
    for right, item in enumerate(items):
        counts[distinct(item) if distinct else right] += 1
        while (item.time - items[left].time).total_seconds() > window_seconds:
            key = distinct(items[left]) if distinct else left
            counts[key] -= 1
            if counts[key] == 0:
                del counts[key]
            left += 1
        if len(counts) >= threshold:
            end = right
            while end + 1 < len(items) and \
                    (items[end + 1].time - items[left].time).total_seconds() <= window_seconds:
                end += 1
            return items[left:end + 1], item
    return None
