"""מנגנון 4: Decision Engine – מחליט normal / fault / attack.

שלבים לכל אשכול (Cluster):
1. איחוד ראיות תלויות: ממצאים שחולקים אירוע טריגר, או מאותו סוג ואותו רכיב, הם ראיה אחת.
   (5 כישלונות התחברות = ראיה אחת, לא 5).
2. ציון משולב (Noisy-OR): 1 − Π(1 − weight). כמה ראיות חלשות מצטברות, אבל אף פעם לא ל-1.
3. attack רק אם: לפחות 2 ראיות עצמאיות שאחת מהן attack_indicator והציון ≥ סף,
   או אינדיקטור אחד חזק מאוד. חריגה סטטיסטית בודדת – לעולם לא.
4. fault כשיש ממצאי תקלה בלי ראיות התקפיות. normal כשאין ממצא משמעותי
   (ואם יש חשד חלש – normal + "דורש בדיקה", הממצאים לא נמחקים).
5. confidence (כמה אנחנו בטוחים) נפרד מ-severity (כמה זה חמור).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from engine.models import Cluster, ContextItem, Finding, Kind, unique


def noisy_or(weights: list[float]) -> float:
    product = 1.0
    for w in weights:
        product *= (1.0 - max(0.0, min(1.0, w)))
    return 1.0 - product


def clip(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


@dataclass
class EvidenceGroup:
    """ראיה עצמאית אחת (יכולה לכלול כמה ממצאים שמתארים את אותה תצפית)."""
    findings: list[Finding]

    @property
    def main(self) -> Finding:
        return max(self.findings, key=lambda f: (Kind.PRIORITY[f.kind], f.weight))

    @property
    def kind(self) -> str:
        return self.main.kind

    @property
    def weight(self) -> float:
        return max(f.weight for f in self.findings)

    @property
    def first_time(self):
        return min(f.first_time for f in self.findings)

    @property
    def event_ids(self) -> list[str]:
        return unique(e for f in sorted(self.findings, key=lambda f: f.first_time) for e in f.event_ids)

    @property
    def components(self) -> list[str]:
        return unique(c for f in self.findings for c in f.components)


@dataclass
class ClusterDecision:
    cluster: Cluster
    verdict: str
    status: str                 # attack_suspected / fault_detected / needs_review / clear
    score: float                # ציון החשד/התקלה ששימש להחלטה
    confidence: float
    severity: str
    groups: list[EvidenceGroup]
    rule_applied: str           # איזה כלל הכריע (בעברית)
    corroboration: list[ContextItem] = field(default_factory=list)
    explanations: list[ContextItem] = field(default_factory=list)
    entry_point: dict | None = None

    @property
    def attack_groups(self) -> list[EvidenceGroup]:
        return [g for g in self.groups if g.kind == Kind.ATTACK_INDICATOR]

    @property
    def independent_groups(self) -> list[EvidenceGroup]:
        return [g for g in self.groups if g.kind in (Kind.ATTACK_INDICATOR, Kind.SUSPICIOUS)]

    @property
    def fault_groups(self) -> list[EvidenceGroup]:
        return [g for g in self.groups if g.kind == Kind.FAULT]


@dataclass
class Decision:
    verdict: str
    status: str
    confidence: float
    severity: str
    primary: ClusterDecision | None
    all: list[ClusterDecision]


class DecisionEngine:
    def __init__(self, graph, config: dict, explanation_reduce_factor: float):
        self.graph = graph
        self.cfg = config
        self.explanation_reduce = explanation_reduce_factor   # מ-context.yaml

    # ------------------------------------------------------------------
    def group_evidence(self, findings: list[Finding]) -> list[EvidenceGroup]:
        """מאחד ממצאים תלויים לראיה אחת."""
        n = len(findings)
        parent = list(range(n))

        def find(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        for i in range(n):
            for j in range(i + 1, n):
                a, b = findings[i], findings[j]
                same_type = a.category == b.category and a.components[:1] == b.components[:1]
                if same_type or set(a.trigger_event_ids) & set(b.trigger_event_ids):
                    parent[find(i)] = find(j)
        buckets: dict[int, list[Finding]] = {}
        for i, f in enumerate(findings):
            buckets.setdefault(find(i), []).append(f)
        return sorted((EvidenceGroup(g) for g in buckets.values()), key=lambda g: g.first_time)

    def decide_cluster(self, cluster: Cluster, missing_checks: int) -> ClusterDecision:
        a, conf, rev = self.cfg["attack"], self.cfg["confidence"], self.cfg["review"]
        groups = self.group_evidence(cluster.findings)
        attack_groups = [g for g in groups if g.kind == Kind.ATTACK_INDICATOR]
        indep = [g for g in groups if g.kind in (Kind.ATTACK_INDICATOR, Kind.SUSPICIOUS)]
        faults = [g for g in groups if g.kind == Kind.FAULT]
        corroboration = [c for c in cluster.context if c.role == "corroboration" and c.weight > 0]
        explanations = [c for c in cluster.context if c.role == "explanation"]

        attack_score = noisy_or([g.weight for g in indep] +
                                ([c.weight for c in corroboration] if attack_groups else []))
        strong = [g for g in attack_groups if g.weight >= a["strong_indicator_weight"]]
        enough = (len(attack_groups) >= a["min_attack_indicators"] and len(indep) >= a["min_independent_evidence"]
                  and attack_score >= a["min_score"])

        if attack_groups and (enough or strong):
            rule = (f"{len(indep)} ראיות עצמאיות ({len(attack_groups)} התקפיות), ציון {attack_score:.2f}"
                    if enough else f"אינדיקטור התקפי חזק מאוד (משקל {strong[0].weight:.2f})")
            decision = ClusterDecision(cluster, "attack", "attack_suspected", attack_score,
                                       round(clip(attack_score, conf["min"], conf["max"]), 2),
                                       "", groups, rule, corroboration, explanations)
            decision.entry_point = self._entry_point(cluster)
        elif faults:
            fault_score = noisy_or([g.weight for g in faults])
            confidence = clip(conf["fault_base"] + (1 - conf["fault_base"]) * fault_score, conf["min"], conf["max"])
            rule = f"{len(faults)} ממצאי תקלה בלי ראיות התקפיות מספיקות"
            decision = ClusterDecision(cluster, "fault", "fault_detected", fault_score, round(confidence, 2),
                                       "", groups, rule, corroboration, explanations)
        else:
            suspicion = noisy_or([g.weight for g in groups])
            if explanations:
                suspicion *= self.explanation_reduce
            penalty = min(missing_checks * conf["missing_check_penalty"], conf["missing_penalty_cap"])
            confidence = clip(conf["normal_max"] - suspicion - penalty, conf["normal_min"], conf["normal_max"])
            status = "needs_review" if suspicion >= rev["min_score"] else "clear"
            if attack_groups:
                rule = "יש אינדיקטור התקפי אחד אבל אין ראיה עצמאית נוספת שקשורה אליו – לא מספיק ל-attack"
            elif explanations:
                rule = "חריגות חלשות שמוסברות בדיווח על פעילות מתוכננת"
            else:
                rule = "רק חריגות/חשדות חלשים – לא מספיק ל-attack"
            decision = ClusterDecision(cluster, "normal", status, suspicion, round(confidence, 2),
                                       "", groups, rule, corroboration, explanations)
        decision.severity = self._severity(decision)
        return decision

    def decide(self, clusters: list[Cluster], missing_checks: int, has_events: bool) -> Decision:
        conf = self.cfg["confidence"]
        decisions = [self.decide_cluster(c, missing_checks) for c in clusters]
        order = {"attack": 0, "fault": 1, "normal": 2}
        ranked = sorted(decisions, key=lambda d: (order[d.verdict], -d.score))
        primary = ranked[0] if ranked else None
        if primary is None:
            if not has_events:
                return Decision("normal", "no_data", conf["empty_window"], self.cfg["severity"]["normal"], None, [])
            penalty = min(missing_checks * conf["missing_check_penalty"], conf["missing_penalty_cap"])
            confidence = round(clip(conf["normal_max"] - penalty, conf["normal_min"], conf["normal_max"]), 2)
            return Decision("normal", "clear", confidence, self.cfg["severity"]["normal"], None, [])
        return Decision(primary.verdict, primary.status, primary.confidence, primary.severity, primary, ranked)

    # ------------------------------------------------------------------
    def _severity(self, d: ClusterDecision) -> str:
        sev = self.cfg["severity"]
        sensitive = [c for c in d.cluster.components if self.graph.is_sensitive(c)]
        if d.verdict == "attack":
            s = sev["attack"]
            impact = any(c.role in ("impact", "corroboration") for c in d.cluster.context)
            if len(sensitive) >= s["critical_min_sensitive"] or (sensitive and impact and s["critical_with_external_impact"]):
                return "critical"
            return s["default"] if sensitive else s["no_sensitive"]
        if d.verdict == "fault":
            s = sev["fault"]
            if any(f.category == "shared_dependency_fault" for f in d.cluster.findings):
                return s["shared_dependency"]
            return s["sensitive"] if sensitive else s["default"]
        return sev["normal"]

    def _entry_point(self, cluster: Cluster) -> dict | None:
        cats = self.cfg["entry_point_categories"]
        candidates = [f for f in cluster.findings if f.category in cats and f.components]
        if not candidates:
            return None
        first = min(candidates, key=lambda f: (f.first_time, cats.index(f.category)))
        comp = first.components[0]
        return {"component_id": comp, "type": self.graph.type_of(comp),
                "reason": f"הממצא החשוד המוקדם ביותר: {first.description}",
                "certainty": "possible"}
