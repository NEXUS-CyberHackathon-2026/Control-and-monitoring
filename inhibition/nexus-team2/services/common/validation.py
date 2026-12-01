"""
בדיקה שכל component_id בקלט קיים ב-assets.json.
זה כלל מפורש במסמך ("כל component_id חייב להופיע ב-assets.json").
Pydantic בודק מבנה; כאן בודקים תוכן מול המפה המשותפת.
"""
from collections.abc import Iterable

from fastapi import HTTPException


def ensure_known_components(component_ids: Iterable[str], known_ids: set[str]) -> None:
    """זורק 422 אם יש מזהה רכיב שלא קיים ב-assets.json."""
    unknown = sorted(set(component_ids) - known_ids)
    if unknown:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown component_id(s), not in assets.json: {unknown}",
        )
