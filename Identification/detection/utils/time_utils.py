"""פונקציות זמן. כל הזמנים במערכת הם UTC, ואף פונקציה לא משתמשת בשעון המחשב."""
from __future__ import annotations

from datetime import datetime, timezone

UTC = timezone.utc


class TimeParseError(ValueError):
    """זמן שלא ניתן לפענח."""


def parse_time(value) -> tuple[datetime, bool]:
    """ממיר מחרוזת ISO-8601 (או datetime) לזמן UTC.

    מחזיר (זמן, assumed_utc). assumed_utc=True אם לא צוין אזור זמן והנחנו UTC.
    """
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise TimeParseError("זמן ריק")
        if text[-1] in "Zz":                      # Python 3.10 לא מכיר 'Z'
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise TimeParseError(f"זמן לא תקין: {value!r}") from exc
    else:
        raise TimeParseError(f"זמן חייב להיות מחרוזת, התקבל {type(value).__name__}")

    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC), True
    return dt.astimezone(UTC), False


def parse_utc(value) -> datetime:
    """כמו parse_time, אבל מחזיר רק את הזמן."""
    return parse_time(value)[0]


def to_iso_z(dt: datetime) -> str:
    """datetime → '2026-12-01T10:05:00Z'."""
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def seconds_between(start: datetime, end: datetime) -> float:
    """כמה שניות עברו מ-start עד end (שלילי אם end לפני start)."""
    return (end - start).total_seconds()
