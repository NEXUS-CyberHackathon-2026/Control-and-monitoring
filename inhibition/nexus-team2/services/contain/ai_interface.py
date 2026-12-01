"""
הממשק ל-AI של חגית: דירוג, המלצה והסבר, רק על חלופות שהאלגוריתם שלנו כבר יצר.

זרימה (ב-service.py):
  1. RuleBasedRanker מדרג וממליץ, כמו תמיד. זו התוצאה אם ה-AI לא קיים או נכשל.
  2. build_ai_request בונה בקשה (dict) עם האירוע והחלופות המחושבות.
  3. AIAdvisor.advise מחזיר dict: ranking, recommended, explanations.
  4. apply_ai_advice מאמת את התשובה. כל חריגה -> AIAdviceError -> חוזרים לחוקים.

ה-AI לא יכול: להוסיף או להשמיט חלופות, לשנות action/target/risk/stops_threat/service_impact,
או להמליץ על חלופה שהחוקים פוסלים (סיכון שלא ברשימת recommendable_risks, stops_threat=none,
או חלופה שלא ניתן לבצע כרגע).
ההסברים של ה-AI מצורפים ל-reason אחרי "AI:" ולא מחליפים את העובדות המחושבות.
timeout: השירות מחכה לכל היותר policy.ai_timeout_sec (ברירת מחדל 3 שניות), ואז חוזר לחוקים.
"""
from collections.abc import Sequence
from typing import Any, Protocol

from services.common.schemas import Investigation
from services.contain.incidents import IncidentContext
from services.contain.policy import ContainPolicy
from services.contain.ranking import ScoredOption

ALLOWED_ADVICE_KEYS = frozenset({"ranking", "recommended", "explanations"})


class AIAdviceError(ValueError):
    """תשובת ה-AI לא תקינה. השירות חוזר לדירוג לפי החוקים."""


class AIAdvisor(Protocol):
    """מה שחגית מממשת: מקבלת dict ומחזירה dict, לפי הדוגמה ב-INTEGRATION.md."""
    def advise(self, request: dict[str, Any]) -> dict[str, Any]: ...


def is_recommendable(option: ScoredOption, policy: ContainPolicy) -> bool:
    return (option.executable and option.risk in policy.recommendable_risks
            and option.stops_threat != "none")


def build_ai_request(ctx: IncidentContext, investigation: Investigation | None,
                     ranked: Sequence[ScoredOption], rule_recommended: ScoredOption | None,
                     policy: ContainPolicy, reasons: dict[str, str]) -> dict[str, Any]:
    return {
        "incident_id": ctx.incident_id,
        "investigation_complete": ctx.confirmed,
        "attack_type": investigation.attack_type if investigation else None,
        "severity": investigation.severity if investigation else None,
        "entry_point": ctx.entry_points[0] if len(ctx.entry_points) == 1 else None,
        "affected_components": list(ctx.affected),
        "summary": investigation.summary if investigation else None,
        "rule_based": {
            "ranking": [o.option_id for o in ranked],
            "recommended": rule_recommended.option_id if rule_recommended else None,
        },
        "options": [
            {
                "option_id": o.option_id,
                "action": o.candidate.action,
                "target": o.candidate.target,
                "stops_threat": o.stops_threat,
                "risk": o.risk,
                "service_impact": o.impact.service_impact,
                "may_recommend": is_recommendable(o, policy),
                "reason": reasons[o.option_id],
            }
            for o in ranked
        ],
    }


def apply_ai_advice(advice: Any, ranked: Sequence[ScoredOption], policy: ContainPolicy
                    ) -> tuple[list[ScoredOption], ScoredOption | None, dict[str, str]]:
    """מאמת את תשובת ה-AI ומחזיר (דירוג חדש, מומלצת, הסברים). כל חריגה = AIAdviceError."""
    if not isinstance(advice, dict):
        raise AIAdviceError("advice must be a JSON object")
    extra = set(advice) - ALLOWED_ADVICE_KEYS
    if extra:
        raise AIAdviceError(f"advice has fields the AI may not set: {sorted(extra)}")

    by_id = {o.option_id: o for o in ranked}
    ranking = advice.get("ranking")
    if (not isinstance(ranking, list) or not all(isinstance(i, str) for i in ranking)
            or len(ranking) != len(by_id) or set(ranking) != set(by_id)):
        raise AIAdviceError("ranking must list every option_id exactly once, and nothing else")

    recommended_id = advice.get("recommended")
    recommended: ScoredOption | None = None
    if recommended_id is not None:
        if recommended_id not in by_id:
            raise AIAdviceError(f"recommended {recommended_id!r} is not one of the options")
        recommended = by_id[recommended_id]
        if not is_recommendable(recommended, policy):
            raise AIAdviceError(f"{recommended_id} may not be recommended (risk/stops_threat)")

    explanations_raw = advice.get("explanations") or {}
    if not isinstance(explanations_raw, dict):
        raise AIAdviceError("explanations must be an object of option_id -> text")
    explanations: dict[str, str] = {}
    for option_id, text in explanations_raw.items():
        if option_id not in by_id or not isinstance(text, str):
            raise AIAdviceError(f"bad explanation for {option_id!r}")
        if text.strip():
            explanations[option_id] = text.strip()[:policy.ai_explanation_max_chars]

    return [by_id[i] for i in ranking], recommended, explanations
