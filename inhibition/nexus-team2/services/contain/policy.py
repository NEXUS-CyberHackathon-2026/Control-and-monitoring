"""
מדיניות הבלימה: כל ההנחות העסקיות במקום אחד, בלי לוגיקה.

כל ערך כאן הוא הצעה ראשונית שצריך לתאם עם הצוות ועם צוות המחולל.
כדי לשנות מדיניות מעבירים ContainPolicy אחר ל-ContainService, בלי לגעת באלגוריתם.

הנחות שדורשות אישור של צוות המחולל (פירוט ב-INTEGRATION.md):
  G1. fallback_outcome: local_fixed_plan / manual_from_dispatch = תפקוד חלקי, blank / none = אין תפקוד
  G2. action_effect: רק isolate ו-shutdown מנתקים את התלויים; switch_to_fallback מנתק את היעד מהתלות שלו
  G3. reset_credentials / restore_config / block_ip לא משנים מצב שירות בסימולציה
  G4. new_status שהמחולל מחזיר לכל פעולה (למשל isolate -> isolated)
  G5. בידוד נקודת הכניסה מנתק את התוקף לגמרי (full_stop_model_approved)
  G6. איך מעבירים כתובת IP בפעולת block_ip (אין שדה כזה ב-08_action.json)
  G7. idempotency לפי action_id במחולל, כדי למנוע ביצוע כפול אחרי קריסה
"""
from dataclasses import dataclass, field
from typing import Literal

Outcome = Literal["at_risk", "degraded", "lost"]
Effect = Literal["disconnect", "fallback", "none"]

# סדר חומרה של מצב רכיב או שירות אחרי פעולה
OUTCOME_RANK: dict[str, int] = {"at_risk": 1, "degraded": 2, "lost": 3}
RISK_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2}
STOPS_RANK: dict[str, int] = {"none": 0, "partial": 1, "full": 2}


@dataclass(frozen=True)
class ContainPolicy:
    # שירותים קריטיים
    critical_services: frozenset[str] = frozenset({"emergency_priority", "traffic_flow"})

    # מה קורה לרכיב שאיבד את התלות שלו, לפי ה-fallback שלו.
    # fallback לא מבטיח תפקוד מלא, ולכן אף ערך לא מסומן כתקין.
    # fallback שאינו מוכר מטופל כ-lost ומסמן את ההערכה כחלקית.
    fallback_outcome: dict[str, Outcome] = field(default_factory=lambda: {
        "local_fixed_plan": "degraded",      # תפקוד מקומי חלופי
        "manual_from_dispatch": "degraded",  # תפקוד ידני חלופי
        "blank": "lost",                     # תצוגה ריקה, אין מידע לנהגים
        "none": "lost",                      # אין חלופה
    })
    # רכיב שאין לו שדה fallback בכלל
    missing_fallback_outcome: Outcome = "lost"

    # האם הפעולה מנתקת את הרכיב מהתלויים בו.
    # רק בידוד וכיבוי מנתקים; שחזור, איפוס וחסימת IP לא משנים את מצב השירות.
    action_effect: dict[str, Effect] = field(default_factory=lambda: {
        "isolate": "disconnect",
        "shutdown": "disconnect",
        "switch_to_fallback": "fallback",
        "reset_credentials": "none",
        "restore_config": "none",
        "block_ip": "none",
    })

    # (מצב שירות, האם קריטי) -> סיכון
    risk_matrix: dict[tuple[str, bool], str] = field(default_factory=lambda: {
        ("lost", True): "high",
        ("degraded", True): "medium",
        ("at_risk", True): "medium",
        ("lost", False): "medium",
        ("degraded", False): "low",
        ("at_risk", False): "low",
    })
    # כשחסר מידע (fallback לא מוכר, תלות שבורה בגרף), הסיכון לא יירד מתחת לרמה הזו
    risk_floor_when_incomplete: str = "medium"

    # אפשר להמליץ רק על חלופה ברמות האלה
    recommendable_risks: frozenset[str] = frozenset({"low", "medium"})

    # סיווג attack_type (מחרוזת חופשית) לקטגוריה לפי מילות מפתח. הראשון שמתאים קובע.
    attack_keywords: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("account_compromise", ("account", "credential", "password", "login", "brute")),
        ("malware", ("malware", "ransom", "botnet", "worm", "trojan")),
        ("dos", ("dos", "flood")),
        ("config_tampering", ("config", "tamper", "manipulat", "spoof")),
    )

    # אילו פעולות רלוונטיות לכל קטגוריה: על נקודת הכניסה ועל רכיבים שנפגעו
    category_actions: dict[str, dict[str, tuple[str, ...]]] = field(default_factory=lambda: {
        "account_compromise": {
            "entry": ("isolate", "reset_credentials", "block_ip"),
            "affected": ("restore_config", "switch_to_fallback", "shutdown"),
        },
        "config_tampering": {
            "entry": ("isolate", "block_ip"),
            "affected": ("restore_config", "switch_to_fallback", "shutdown"),
        },
        "malware": {
            "entry": ("isolate", "shutdown", "block_ip"),
            "affected": ("isolate", "shutdown"),
        },
        "dos": {
            "entry": ("block_ip", "switch_to_fallback"),
            "affected": ("switch_to_fallback",),
        },
        "unknown": {
            "entry": ("isolate", "block_ip"),
            "affected": ("switch_to_fallback", "shutdown"),
        },
    })

    # פעולות שמנתקות את התוקף כשמבוצעות על נקודת הכניסה
    source_cutting_actions: frozenset[str] = frozenset({"isolate", "shutdown"})
    # קטגוריות שבהן איפוס הרשאות רלוונטי
    credential_categories: frozenset[str] = frozenset({"account_compromise"})

    # ---------- עצירת איום (stops_threat) ----------
    # מודל הסימולציה: full מותר רק כשכל התנאים הבאים מתקיימים (assessment.full_stop_blockers):
    #   1. יש חקירה מלאה (לא רק ממצאים חלקיים)
    #   2. סוג התקיפה ברשימה full_stop_categories: תקיפה שמופעלת דרך ערוץ השליטה של
    #      נקודת הכניסה, כך שניתוק נקודת הכניסה מנתק את התוקף
    #   3. הפעולה מנתקת (source_cutting_actions) ומבוצעת על נקודת הכניסה
    #   4. יש נקודת כניסה אחת בלבד
    #   5. כל רכיב שנפגע נמצא במסלול התקיפה (תלוי בנקודת הכניסה בגרף)
    #   6. אין ממצא על רכיב מחוץ למסלול התקיפה (חשד לאחיזה נוספת של התוקף)
    #   7. גרף התלויות שלם (אין תלויות שבורות), אחרת אי אפשר לסמוך על המסלול
    # נגישות בגרף לבדה אף פעם לא מספיקה.
    full_stop_categories: frozenset[str] = frozenset({"account_compromise", "config_tampering"})
    #   8. מודל העצירה המלאה אושר על ידי צוות המחולל (הנחה G5: בידוד נקודת הכניסה
    #      מנתק את התוקף לגמרי בסימולציה). עד לאישור: partial, וה-reason מסביר למה.
    full_stop_model_approved: bool = False

    # כלל עצירה לכל פעולה, לפי תפקיד היעד. ערכים:
    #   "full_if_conditions"        full אם כל התנאים למעלה מתקיימים, אחרת partial
    #   "partial"                   partial
    #   "partial_if_credential"     partial רק בקטגוריה של חשבון שנפרץ, אחרת none
    #   "partial_if_on_attack_path" partial רק אם היעד במסלול התקיפה, אחרת none
    #   "none"                      none
    entry_stop_rules: dict[str, str] = field(default_factory=lambda: {
        "isolate": "full_if_conditions",
        "shutdown": "full_if_conditions",
        "reset_credentials": "partial_if_credential",
        "block_ip": "partial",             # התוקף יכול להחליף כתובת
        "switch_to_fallback": "none",      # שומר על השירות, לא בולם את התוקף
        "restore_config": "none",
    })
    affected_stop_rules: dict[str, str] = field(default_factory=lambda: {
        "isolate": "partial",                       # מנתק את התוקף מהרכיב הזה בלבד
        "shutdown": "partial",
        "switch_to_fallback": "partial_if_on_attack_path",  # מפסיק לקבל פקודות מהתלות
        "restore_config": "none",                   # מתקן נזק, לא בולם איום פעיל
        "reset_credentials": "none",
        "block_ip": "none",
    })
    # בלי חקירה מלאה, stops_threat לא יעלה על הרמה הזו
    max_stop_without_investigation: str = "partial"

    # ---------- ייחוס כתובת IP לתוקף (incidents.extract_attacker_ips) ----------
    # כתובת נחשבת כתובת המקור של התוקף רק כשכל אלה מתקיימים:
    #   - המשפט מכיל מילה שמייחסת לתוקף (attacker_ip_keywords)
    #   - ממש לפני הכתובת (עד source_cue_window תווים) יש סימון מקור מפורש (ip_source_cues)
    #   - ממש לפני הכתובת אין סימון של יעד/קורבן/גורם לגיטימי (ip_non_source_cues)
    #   - כתובת IPv4 תקינה, לא של רכיב עירוני, ולא loopback/multicast/שמורה
    #   - בכל המשפטים על התוקף באירוע יש בדיוק כתובת אפשרית אחת. יותר מאחת = לא מנחשים
    attacker_ip_keywords: tuple[str, ...] = (
        "תוקף", "attacker", "זדוני", "malicious", "חשוד", "suspicious",
        "חיצוני", "external",
    )
    ip_source_cues: tuple[str, ...] = (
        "מכתובת", "מהכתובת", "כתובת מקור", "מקור", "מ-", "source", "src", "from",
    )
    ip_non_source_cues: tuple[str, ...] = (
        "יעד", "אל", "ל-", "קורבן", "לגיטימי", "מורשה", "שרת", "השרת",
        "destination", "dst", "to", "target", "victim", "legitimate", "authorized", "server",
    )
    source_cue_window: int = 25

    # ---------- פעולות שאי אפשר לבצע עדיין ----------
    # החלופה מוצגת, אבל לא מומלצת ולא נבנית ממנה פעולה, עד שהחסר ייסגר.
    non_executable_actions: dict[str, str] = field(default_factory=lambda: {
        "block_ip": "ב-08_action.json אין שדה לכתובת IP, ולכן המחולל לא יודע מה לחסום; "
                    "ממתין להסכמה עם צוות המחולל",
    })

    # ---------- ביצוע אוטומטי (החלטה פתוחה 1, לא סוכמה) ----------
    # כבוי עד שיסוכם עם הבקרה. גם כשיופעל: רק חלופה מומלצת, עם חקירה מלאה,
    # מידע שלם, ובסיכון שלא עולה על auto_execution_max_risk.
    auto_execution_enabled: bool = False
    auto_execution_max_risk: str = "low"

    # ---------- אישור מהבקרה ----------
    # מקורות שמותר להם להעביר אישור. זו בדיקה פנימית בלבד, לא אימות אבטחתי;
    # אימות אמיתי (רשת/טוקן) צריך להיסגר עם צוות הבקרה.
    trusted_approval_sources: frozenset[str] = frozenset({"ctrl"})

    # ---------- AI ----------
    ai_explanation_max_chars: int = 300
    # כמה זמן מחכים לתשובת ה-AI. אחרי זה: דירוג החוקים.
    # זו מגבלה על ההמתנה, לא על ה-AI עצמו: הקריאה ממשיכה לרוץ ברקע עד שתסתיים.
    ai_timeout_sec: float = 3.0

    # שובר שוויון קבוע בדירוג
    action_order: tuple[str, ...] = (
        "isolate", "block_ip", "reset_credentials",
        "restore_config", "switch_to_fallback", "shutdown",
    )

    def classify_attack(self, attack_type: str | None) -> str:
        if not attack_type:
            return "unknown"
        text = attack_type.lower()
        for category, keywords in self.attack_keywords:
            if any(word in text for word in keywords):
                return category
        return "unknown"


DEFAULT_POLICY = ContainPolicy()
