"""
ניתוח השפעה של פעולה על השירותים, על בסיס הגרף הקיים.

מצבים אפשריים: lost (אין תפקוד), degraded (תפקוד חלקי דרך fallback),
at_risk (תלוי ברכיב שנפגע חלקית, התוצאה לא ודאית).

התפשטות: הורה lost -> הילד עובר ל-fallback שלו; הורה degraded/at_risk -> הילד at_risk.
מצב רכיב יכול רק לעלות בחומרה (מוגבל ל-3 רמות), ולכן גם במעגל זה נעצר.
סיבוכיות לכל (פעולה, יעד): O(V+E). התוצאה נשמרת במטמון כי הגרף קבוע.
"""
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from services.contain.graph import DependencyGraph
from services.contain.policy import OUTCOME_RANK, ContainPolicy


@dataclass(frozen=True)
class ImpactAssessment:
    action: str
    target: str
    component_states: Mapping[str, str]      # רכיב -> מצב (רק רכיבים שמושפעים)
    service_states: Mapping[str, str]        # שירות -> המצב הגרוע ביותר
    potentially_affected: tuple[str, ...]    # כל התלויים ביעד לפי הגרף
    already_affected: tuple[str, ...]        # מתוכם, אלה שכבר נפגעו בתקיפה
    observed_outside_graph: tuple[str, ...]  # נפגעו בתקיפה אבל לא נגישים מהיעד בגרף
    incomplete: bool                         # חסר מידע: fallback לא מוכר או תלות שבורה

    @property
    def service_impact(self) -> list[str]:
        """שירותים שצפויה בהם פגיעה בפועל (lost/degraded). at_risk לא נכלל."""
        return [s for s, state in self.service_states.items() if state in ("lost", "degraded")]


class ImpactAnalyzer:
    def __init__(self, graph: DependencyGraph, policy: ContainPolicy) -> None:
        self.graph = graph
        self.policy = policy
        self._graph_incomplete = bool(graph.invalid_dependencies)
        self._cache: dict[tuple[str, str], tuple[dict[str, str], bool]] = {}

    def _fallback_outcome(self, component_id: str) -> tuple[str, bool]:
        """(מצב, האם המידע לא מוכר)"""
        fallback = self.graph.component_info(component_id).fallback
        if fallback is None:
            return self.policy.missing_fallback_outcome, False
        if fallback in self.policy.fallback_outcome:
            return self.policy.fallback_outcome[fallback], False
        return "lost", True

    def _propagate(self, effect: str, target: str) -> tuple[dict[str, str], bool]:
        key = (effect, target)
        if key in self._cache:
            return self._cache[key]

        incomplete = False
        states: dict[str, str] = {}
        if effect != "none":
            if effect == "disconnect":
                start = "lost"
            else:  # fallback
                start, incomplete = self._fallback_outcome(target)
            states[target] = start
            queue: deque[str] = deque([target])
            while queue:
                parent = queue.popleft()
                for child in self.graph.direct_dependents(parent):
                    if child == target:
                        continue
                    if states[parent] == "lost":
                        new_state, unknown = self._fallback_outcome(child)
                        incomplete |= unknown
                    else:
                        new_state = "at_risk"
                    if OUTCOME_RANK[new_state] > OUTCOME_RANK.get(states.get(child, ""), 0):
                        states[child] = new_state
                        queue.append(child)

        result = (states, incomplete or self._graph_incomplete)
        self._cache[key] = result
        return result

    def assess(self, action: str, target: str, observed_affected: Iterable[str]) -> ImpactAssessment:
        effect = self.policy.action_effect[action]
        states, incomplete = self._propagate(effect, target)
        observed = [c for c in observed_affected if c in self.graph]
        report = self.graph.analyze_impact(target, observed_affected=observed)

        service_states: dict[str, str] = {}
        for component_id, state in states.items():
            for service in self.graph.component_info(component_id).services:
                current = service_states.get(service)
                if current is None or OUTCOME_RANK[state] > OUTCOME_RANK[current]:
                    service_states[service] = state

        return ImpactAssessment(
            action=action,
            target=target,
            component_states=dict(states),
            service_states=service_states,
            potentially_affected=report.potentially_affected,
            already_affected=report.confirmed_affected,
            observed_outside_graph=report.observed_outside_graph,
            incomplete=incomplete,
        )
