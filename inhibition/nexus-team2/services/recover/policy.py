"""
מדיניות ההתאוששות: כל ההנחות במקום אחד, בלי לוגיקה.
כדי לשנות מדיניות מעבירים RecoverPolicy אחר ל-RecoverService.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class RecoverPolicy:
    # סדר שחזור: חירום, אחריו רמזורים, אחריו שילוט, ואז השאר
    service_order: tuple[str, ...] = (
        "emergency_priority", "traffic_flow", "road_info", "video_monitoring", "parking",
    )

    # ציון בריאות לכל מצב רכיב, לחישוב progress_pct
    status_score: dict[str, float] = field(default_factory=lambda: {
        "ok": 1.0, "degraded": 0.5, "down": 0.0, "isolated": 0.0,
    })

    # חומרה, לחישוב מצב שירות לפי הרכיב הגרוע ביותר
    status_rank: dict[str, int] = field(default_factory=lambda: {
        "ok": 0, "degraded": 1, "down": 2, "isolated": 2,
    })

    # רכיב של שירות שנפגע לפי המחקר, אבל אין עליו דיווח: מניחים degraded (שמרני)
    unreported_affected_status: str = "degraded"

    # next_step לשירות תקין
    ok_step: dict[str, str] = field(default_factory=lambda: {
        "emergency_priority": "לוודא שהתיעדוף ממשיך לעבוד",
        "traffic_flow": "לוודא שהרמזורים ממשיכים לעבוד",
        "road_info": "לוודא שהשלטים מציגים מידע נכון",
        "video_monitoring": "לוודא שהמצלמות ממשיכות לשדר",
        "parking": "לוודא שחיישני החניה מדווחים",
    })

    # next_step לרכיב פגוע. {c} = מזהה הרכיב
    fix_step: dict[str, str] = field(default_factory=lambda: {
        "emergency_priority": "תיעדוף ידני מהמוקד עד שחזור {c}",
        "traffic_flow": "restore_config ל-{c} מגיבוי",
        "road_info": "ניקוי תוכן מזויף מ-{c}",
        "video_monitoring": "להחזיר את {c} לפעולה ולבדוק את ההקלטות",
        "parking": "לאפס את {c} ולבדוק שהנתונים מתעדכנים",
    })

    # רכיב שמושבת או מבודד: קודם מחזירים אותו לפעולה
    restart_prefix: str = "להחזיר את {c} לפעולה, ואז "

    # פעולה שכבר בוצעה על הרכיב ועדיין לא תקין: בודקים אותה במקום לחזור עליה
    verify_step: str = "לבדוק שה-{action} ל-{c} הצליח"
