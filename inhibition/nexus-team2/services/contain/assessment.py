"""
שתי הערכות נפרדות: כמה הפעולה עוצרת את האיום (stops_threat),
וכמה היא מסוכנת לשירותים (risk). אין ביניהן תלות.
הכללים עצמם נמצאים ב-policy.py; כאן רק מפעילים אותם.
"""
from services.contain.candidates import Candidate
from services.contain.impact import ImpactAssessment
from services.contain.incidents import IncidentContext
from services.contain.policy import RISK_RANK, STOPS_RANK, ContainPolicy


def full_stop_blockers(candidate: Candidate, ctx: IncidentContext,
                       impact: ImpactAssessment, policy: ContainPolicy) -> list[str]:
    """
    מה מונע full. רשימה ריקה = כל התנאים של מודל הסימולציה מתקיימים.
    המחרוזות קצרות ונכנסות ל-reason.
    """
    blockers: list[str] = []
    if not ctx.confirmed:
        blockers.append("אין חקירה מלאה")
    if ctx.category not in policy.full_stop_categories:
        blockers.append(f"סוג התקיפה ({ctx.category}) לא מנותק רק דרך נקודת הכניסה")
    if candidate.role != "entry" or candidate.action not in policy.source_cutting_actions:
        blockers.append("הפעולה לא מנתקת את נקודת הכניסה")
    if len(ctx.entry_points) != 1:
        blockers.append("אין נקודת כניסה אחת ודאית")
    outside = [c for c in ctx.affected if c not in ctx.attack_path and c not in ctx.entry_points]
    if outside or impact.observed_outside_graph:
        blockers.append("יש רכיבים פגועים מחוץ למסלול התקיפה: "
                        + ", ".join(dict.fromkeys([*outside, *impact.observed_outside_graph])))
    if ctx.unexplained:
        blockers.append("ממצאים על רכיבים מחוץ למסלול: " + ", ".join(ctx.unexplained))
    if not ctx.graph_complete:
        blockers.append("גרף התלויות לא שלם")
    if not policy.full_stop_model_approved:
        blockers.append("ההנחה שבידוד נקודת הכניסה מנתק את התוקף לגמרי "
                        "טרם אושרה על ידי צוות המחולל")
    return blockers


def assess_stops_threat(candidate: Candidate, ctx: IncidentContext,
                        impact: ImpactAssessment, policy: ContainPolicy) -> str:
    rules = policy.entry_stop_rules if candidate.role == "entry" else policy.affected_stop_rules
    rule = rules.get(candidate.action, "none")   # פעולה בלי כלל = none (שמרני)

    if rule == "full_if_conditions":
        level = "partial" if full_stop_blockers(candidate, ctx, impact, policy) else "full"
    elif rule == "partial_if_credential":
        level = "partial" if ctx.category in policy.credential_categories else "none"
    elif rule == "partial_if_on_attack_path":
        level = "partial" if candidate.target in ctx.attack_path else "none"
    elif rule == "partial":
        level = "partial"
    else:
        level = "none"

    if not ctx.confirmed and STOPS_RANK[level] > STOPS_RANK[policy.max_stop_without_investigation]:
        level = policy.max_stop_without_investigation
    return level


def assess_risk(impact: ImpactAssessment, policy: ContainPolicy) -> str:
    risk = "low"
    for service, state in impact.service_states.items():
        level = policy.risk_matrix[(state, service in policy.critical_services)]
        if RISK_RANK[level] > RISK_RANK[risk]:
            risk = level
    if impact.incomplete and RISK_RANK[risk] < RISK_RANK[policy.risk_floor_when_incomplete]:
        risk = policy.risk_floor_when_incomplete
    return risk
