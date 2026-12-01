"""
דירוג דטרמיניסטי מבוסס חוקים, המלצה, וניסוח reason מתוך החישוב.
זה גם ה-fallback כשה-AI לא זמין: ranker של AI יממש את אותו Protocol.
"""
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from services.contain.candidates import Candidate
from services.contain.graph import ComponentInfo
from services.contain.impact import ImpactAssessment
from services.contain.incidents import IncidentContext
from services.contain.policy import RISK_RANK, STOPS_RANK, ContainPolicy

ACTION_LABEL = {
    "isolate": "בידוד", "block_ip": "חסימת IP", "reset_credentials": "איפוס הרשאות",
    "restore_config": "שחזור הגדרות", "switch_to_fallback": "מעבר למצב חלופי", "shutdown": "כיבוי",
}
STATE_LABEL = {"lost": "מושבת", "degraded": "פועל חלקית", "at_risk": "בסיכון"}


@dataclass(frozen=True)
class ScoredOption:
    candidate: Candidate
    impact: ImpactAssessment
    stops_threat: str
    risk: str
    option_id: str = ""                  # נקבע בשירות לפני שלב ה-AI
    stop_blockers: tuple[str, ...] = ()  # למה זה לא full (לפעולה שמנתקת את נקודת הכניסה)
    executable: bool = True              # False = מוצגת, אבל אסור לבצע או להמליץ
    blocked_reason: str = ""


class OptionRanker(Protocol):
    def rank(self, options: list[ScoredOption]) -> list[ScoredOption]: ...
    def pick_recommended(self, ranked: list[ScoredOption]) -> ScoredOption | None: ...


class RuleBasedRanker:
    """סדר עדיפויות: (1) לא לפגוע קשות בשירותים קריטיים, (2) לעצור את האיום, (3) למזער נזק."""

    def __init__(self, policy: ContainPolicy) -> None:
        self.policy = policy
        self._action_order = {a: i for i, a in enumerate(policy.action_order)}

    def _key(self, option: ScoredOption) -> tuple:
        impacted = option.impact.service_impact
        critical_hit = sum(1 for s in option.impact.service_states if s in self.policy.critical_services)
        return (
            not option.executable,                                # לא ניתן לביצוע -> לסוף
            option.risk not in self.policy.recommendable_risks,   # לא בטוח -> לסוף
            -STOPS_RANK[option.stops_threat],
            RISK_RANK[option.risk],
            critical_hit,
            len(impacted),
            self._action_order.get(option.candidate.action, len(self._action_order)),
            option.candidate.target,
        )

    def rank(self, options: list[ScoredOption]) -> list[ScoredOption]:
        return sorted(options, key=self._key)

    def pick_recommended(self, ranked: list[ScoredOption]) -> ScoredOption | None:
        """לכל היותר אחת. אם הראשונה לא בטוחה או לא עוצרת כלום, אין המלצה."""
        if not ranked:
            return None
        best = ranked[0]
        if (best.executable and best.risk in self.policy.recommendable_risks
                and best.stops_threat != "none"):
            return best
        return None


def build_reason(option: ScoredOption, ctx: IncidentContext,
                 graph_info: Callable[[str], ComponentInfo]) -> str:
    c, impact = option.candidate, option.impact
    parts: list[str] = [f"{ACTION_LABEL[c.action]} {c.target}"]

    if option.stops_threat == "full":
        parts.append("מנתק את נקודת הכניסה של התוקף; כל תנאי העצירה המלאה מתקיימים")
    elif option.stops_threat == "partial" and c.role == "entry":
        parts.append("פוגע ביכולת התוקף אבל לא מבטיח עצירה מלאה")
    elif option.stops_threat == "partial":
        parts.append(f"מנתק את התוקף מ-{c.target} בלבד, לא את מקור התקיפה")
    else:
        parts.append("לא בולם את האיום (תיקון או שמירה על שירות בלבד)")
    if option.stop_blockers:
        parts.append("לא full כי: " + "; ".join(option.stop_blockers))
    if not option.executable:
        parts.append("לא ניתן לבצע כרגע: " + option.blocked_reason)
    if c.action == "block_ip":
        parts.append("כתובות: " + ", ".join(ctx.attacker_ips))

    if impact.component_states:
        details = []
        for component_id, state in impact.component_states.items():
            info = graph_info(component_id)
            if not info.services:
                continue
            fallback = f", fallback={info.fallback}" if component_id != c.target or c.action == "switch_to_fallback" else ""
            details.append(f"{'/'.join(info.services)} ({component_id}{fallback}): {STATE_LABEL[state]}")
        parts.append("השפעה צפויה: " + ("; ".join(details) if details else "ללא פגיעה בשירותים"))
    else:
        parts.append("הפעולה לא מנתקת תלויות; אין פגיעה צפויה בשירותים")

    if impact.component_states and impact.already_affected:
        parts.append(f"מתוך התלויים, כבר נפגעו בתקיפה: {', '.join(impact.already_affected)}")
    if impact.incomplete:
        parts.append("מידע חסר (fallback לא מוכר או תלות שבורה), ולכן הסיכון הועלה")
    parts.append(f"סיכון {option.risk}")
    return " · ".join(parts)
