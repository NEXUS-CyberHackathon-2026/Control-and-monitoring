"""
יצירת חלופות בלימה ישימות לפי קטגוריית התקיפה, נקודת הכניסה והרכיבים שנפגעו.
"""
from dataclasses import dataclass

from services.contain.graph import DependencyGraph
from services.contain.incidents import IncidentContext
from services.contain.policy import ContainPolicy


@dataclass(frozen=True)
class Candidate:
    action: str
    target: str
    role: str   # "entry" או "affected"


def is_feasible(action: str, target: str, ctx: IncidentContext,
                graph: DependencyGraph, policy: ContainPolicy) -> bool:
    if target not in graph:
        return False
    if action == "block_ip":
        # רק כשיש ראיה שהכתובת קשורה למקור התקיפה: ctx.attacker_ips מכיל רק כתובות
        # שהופיעו באותו משפט עם מילת ייחוס לתוקף ואינן של רכיב עירוני
        # (incidents.extract_attacker_ips). IP שסתם מופיע בטקסט לא נכנס לשם.
        # היעד חייב להיות נקודת הכניסה, שם החסימה רלוונטית.
        return bool(ctx.attacker_ips) and target in ctx.entry_points
    if action == "switch_to_fallback":
        info = graph.component_info(target)
        return (bool(info.services)
                and info.fallback in policy.fallback_outcome
                and info.fallback != "none")
    return True


def generate_candidates(ctx: IncidentContext, graph: DependencyGraph,
                        policy: ContainPolicy) -> list[Candidate]:
    actions = policy.category_actions.get(ctx.category, policy.category_actions["unknown"])
    seen: set[tuple[str, str]] = set()
    result: list[Candidate] = []

    def add(action: str, target: str, role: str) -> None:
        if (action, target) in seen or not is_feasible(action, target, ctx, graph, policy):
            return
        seen.add((action, target))
        result.append(Candidate(action, target, role))

    for target in ctx.entry_points:
        for action in actions["entry"]:
            add(action, target, "entry")
    for target in ctx.affected:
        if target in ctx.entry_points:
            continue
        for action in actions["affected"]:
            add(action, target, "affected")
    return result
