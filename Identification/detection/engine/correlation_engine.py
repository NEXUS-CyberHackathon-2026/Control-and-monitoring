"""מנגנון 2: מנוע קורלציה (Correlation Engine) – בתוך חלון הזמן בלבד.

שלושה חלקים:
1. חוקי אירועים מתוך rules/correlation.yaml (single / threshold / aggregation / sequence).
2. חוקי ממצאים – משלבים תוצאות של מנועים אחרים (למשל: התחברות חשודה + תנועה רוחבית).
3. בניית Clusters – קיבוץ כל הממצאים הקשורים (רכיב/actor/אירוע משותף) לאירוע מועמד אחד.

כל בקשה מקבלת RuleEvaluator חדש → אין מצב גלובלי בין בקשות. לכל חוק ולכל קבוצה מצב נפרד.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from engine.models import Cluster, EngineResult, Event, Finding, Kind, make_finding, unique
from services.event_utils import find_burst

ENGINE = "correlation"


@dataclass
class Occurrence:
    """התאמה אחת של חוק: האירועים שתומכים בה, האירוע שבו היא "קרתה" ומה חדש בה."""
    rule_id: str
    events: list[Event]
    anchor: Event                      # האירוע שבו החוק התקיים (לקישור לשלב הבא)
    trigger: list[Event]
    group: dict = field(default_factory=dict)
    first_anchor: Event | None = None  # האירוע המקשר של השלב הראשון (למשל ה-LOGIN)

    @property
    def time(self):
        return self.anchor.time


def _matches(event: Event, spec: dict) -> bool:
    for path, expected in spec.items():
        value = event.get(path)
        if isinstance(expected, list):
            if value not in expected:
                return False
        elif value != expected:
            return False
    return True


class RuleEvaluator:
    """מריץ את חוקי האירועים. חוקים מסוג sequence יכולים להשתמש בתוצאות של חוק אחר."""

    def __init__(self, rules: list[dict], events: list[Event]):
        self.rules = {r["rule_id"]: r for r in rules}
        self.order = [r["rule_id"] for r in rules]
        self.events = events
        self._memo: dict[str, list[Occurrence]] = {}

    def occurrences(self, rule_id: str) -> list[Occurrence]:
        if rule_id not in self._memo:
            rule = self.rules[rule_id]
            handler = getattr(self, f"_{rule['type']}")
            self._memo[rule_id] = handler(rule)
        return self._memo[rule_id]

    # ---------- סוגי חוקים ----------
    def _single(self, rule) -> list[Occurrence]:
        return [Occurrence(rule["rule_id"], [e], e, [e]) for e in self.events if _matches(e, rule["match"])]

    def _grouped(self, rule) -> dict[tuple, list[Event]]:
        groups: dict[tuple, list[Event]] = defaultdict(list)
        for e in self.events:
            if _matches(e, rule["match"]):
                groups[tuple(e.get(p) for p in rule["group_by"])].append(e)
        return groups

    def _threshold(self, rule) -> list[Occurrence]:
        out = []
        for key, evs in self._grouped(rule).items():
            hit = find_burst(evs, rule["window_seconds"], rule["threshold"])
            if hit:
                burst, reached = hit
                out.append(Occurrence(rule["rule_id"], burst, reached, burst, dict(zip(rule["group_by"], key))))
        return out

    def _aggregation(self, rule) -> list[Occurrence]:
        out = []
        field_path = rule["distinct"]
        for key, evs in self._grouped(rule).items():
            evs = [e for e in evs if e.get(field_path) is not None]
            hit = find_burst(evs, rule["window_seconds"], rule["threshold"], distinct=lambda e: e.get(field_path))
            if hit:
                burst, reached = hit
                out.append(Occurrence(rule["rule_id"], burst, reached, burst, dict(zip(rule["group_by"], key))))
        return out

    def _sequence(self, rule) -> list[Occurrence]:
        first = rule["steps"][0]
        if "rule" in first:
            current = self.occurrences(first["rule"])
        else:
            current = [Occurrence(rule["rule_id"], [e], e, [e]) for e in self.events if _matches(e, first["match"])]
        current = [Occurrence(rule["rule_id"], o.events, o.anchor, o.trigger, o.group, o.anchor) for o in current]
        gap = timedelta(seconds=rule["max_gap_seconds"])
        for step in rule["steps"][1:]:
            nxt = []
            for occ in current:
                used = {e.event_id for e in occ.events}
                cands = [e for e in self.events
                         if e.event_id not in used and _matches(e, step["match"])
                         and occ.time <= e.time <= occ.time + gap
                         and self._linked(occ.anchor, e, rule)]
                if cands:
                    nxt.append(Occurrence(rule["rule_id"], occ.events + cands, cands[0], cands, occ.group,
                                          occ.first_anchor))
            current = nxt
        # מניעת כפילויות: אותה קבוצת אירועים = התאמה אחת
        seen, out = set(), []
        for occ in current:
            key = frozenset(e.event_id for e in occ.events)
            if key not in seen:
                seen.add(key)
                out.append(occ)
        return out

    @staticmethod
    def _linked(prev: Event, nxt: Event, rule) -> bool:
        for prev_field, next_fields in rule["link"].items():
            value = prev.get(prev_field)
            if value is None or value not in [nxt.get(f) for f in next_fields]:
                return False
        for path in rule.get("same_if_present") or []:
            a, b = prev.get(path), nxt.get(path)
            if a is not None and b is not None and a != b:
                return False
        return True


class CorrelationEngine:
    def __init__(self, graph, rule_set):
        self.graph = graph
        self.event_rules = rule_set.event_rules
        self.finding_rules = rule_set.finding_rules

    # ------------------------------------------------------------------ 1. חוקי אירועים
    def run(self, events: list[Event]) -> EngineResult:
        result = EngineResult(ENGINE)
        evaluator = RuleEvaluator(self.event_rules, events)       # חדש לכל בקשה
        for rule in self.event_rules:
            result.checks_run.append(rule["rule_id"])
            for occ in evaluator.occurrences(rule["rule_id"]):
                result.findings.append(self._to_finding(rule, occ))
        if not any(e.event_type in ("LOGIN", "LOGIN_FAILED") and e.details.get("user") for e in events) \
                and any(e.event_type in ("LOGIN", "LOGIN_FAILED") for e in events):
            result.skipped.append("אין details.user באירועי התחברות – הקיבוץ לפי רכיב בלבד")
        return result

    def _to_finding(self, rule: dict, occ: Occurrence) -> Finding:
        comps = []
        for e in occ.events:
            if self.graph.exists(e.component_id):
                comps.append(e.component_id)
            if self.graph.exists(e.actor):
                comps.append(e.actor)
        actor = occ.first_anchor.component_id if occ.first_anchor else None
        targets = unique(e.details.get("dst_component") or e.component_id for e in occ.trigger)
        prev_count = len(occ.events) - len(occ.trigger)
        values = {
            "count": len(occ.events) if rule["type"] != "aggregation" else
            len({e.get(rule["distinct"]) for e in occ.events}),
            "count_prev": prev_count,
            "component": occ.anchor.component_id or "?",
            "group": ", ".join(str(v) for v in occ.group.values() if v is not None) or "?",
            "window": rule.get("window_seconds", rule.get("max_gap_seconds", "")),
            "actor": actor or occ.anchor.actor or "?",
            "targets": ", ".join(t for t in targets if t) or "?",
            "param": occ.anchor.details.get("param", "?"),
        }
        text = rule["explanation"].format_map(defaultdict(lambda: "?", values))
        return make_finding(ENGINE, rule["rule_id"], rule["finding_kind"], rule["category"], rule["weight"],
                            occ.events, text, components=comps, actor=actor or occ.anchor.actor,
                            trigger_events=occ.trigger)

    # ------------------------------------------------------------------ 2. חוקי ממצאים
    def correlate_findings(self, findings: list[Finding]) -> list[Finding]:
        """משלב ממצאים של מנועים שונים לממצאים חדשים (כך המנועים משתפים מידע)."""
        new: list[Finding] = []
        for rule in self.finding_rules:
            if rule["type"] == "finding_threshold":
                new += self._finding_threshold(rule, findings)
            else:
                new += self._finding_sequence(rule, findings)
        return new

    def _finding_threshold(self, rule, findings) -> list[Finding]:
        out = []
        by_comp: dict[str, list[Finding]] = defaultdict(list)
        for f in findings:
            if f.kind in rule["kinds"] and f.components:
                by_comp[f.components[0]].append(f)
        for comp, group in by_comp.items():
            group.sort(key=lambda f: f.first_time)
            for i in range(len(group)):
                window = [g for g in group[i:]
                          if (g.first_time - group[i].first_time).total_seconds() <= rule["window_seconds"]]
                if len({g.category for g in window}) >= rule["threshold"]:
                    out.append(self._combine(rule, window, comp, window))
                    break
        return out

    def _finding_sequence(self, rule, findings) -> list[Finding]:
        out = []
        firsts = [f for f in findings if f.category in rule["first_categories"]]
        thens = [f for f in findings if f.category in rule["then_categories"]]
        for a in firsts:
            comp = a.components[0] if a.components else None
            for b in thens:
                gap = (b.first_time - a.last_time).total_seconds()
                if comp and 0 <= gap <= rule["max_gap_seconds"] and comp in (b.actor, *(b.components[:1])):
                    out.append(self._combine(rule, [a, b], comp, [b]))
        return out

    def _combine(self, rule, parts: list[Finding], comp: str, trigger_parts: list[Finding]) -> Finding:
        values = {"count": len(parts), "component": comp, "window": rule.get("window_seconds", rule.get("max_gap_seconds"))}
        return Finding(engine=ENGINE, rule_id=rule["rule_id"], kind=rule["finding_kind"], category=rule["category"],
                       weight=rule["weight"], components=[c for p in parts for c in p.components],
                       event_ids=[e for p in parts for e in p.event_ids],
                       first_time=min(p.first_time for p in parts), last_time=max(p.last_time for p in parts),
                       description=rule["explanation"].format_map(defaultdict(lambda: "?", values)),
                       actor=comp, trigger_event_ids=[e for p in trigger_parts for e in p.trigger_event_ids])

    # ------------------------------------------------------------------ 3. Clusters
    def build_clusters(self, findings: list[Finding]) -> list[Cluster]:
        """מקבץ ממצאים קשורים. תקלה מצטרפת לאירוע חשוד רק אם קרתה באותו רכיב ואחרי הפעילות החשודה."""
        main = [f for f in findings if f.kind != Kind.FAULT]
        faults = [f for f in findings if f.kind == Kind.FAULT]
        groups = _union(main, _related)

        clusters_findings = [list(g) for g in groups]
        leftover: list[Finding] = []
        for fault in faults:
            home = None
            for group in clusters_findings:
                for f in group:
                    if f.kind in (Kind.SUSPICIOUS, Kind.ATTACK_INDICATOR) and \
                            set(f.components) & set(fault.components) and f.first_time <= fault.first_time:
                        home = group
                        break
                if home:
                    break
            if home is not None:
                home.append(fault)
            else:
                leftover.append(fault)
        clusters_findings += [list(g) for g in _union(leftover, _related)]

        clusters_findings.sort(key=lambda g: min(f.first_time for f in g))
        return [Cluster(cluster_id=f"cluster-{i + 1}", findings=sorted(g, key=lambda f: f.first_time))
                for i, g in enumerate(clusters_findings)]


def _related(a: Finding, b: Finding) -> bool:
    if set(a.components) & set(b.components):
        return True
    if a.actor and a.actor in b.components or b.actor and b.actor in a.components:
        return True
    return bool(set(a.event_ids) & set(b.event_ids))


def _union(items: list[Finding], related) -> list[list[Finding]]:
    """Union-Find פשוט: מחבר פריטים קשורים לקבוצות."""
    parent = list(range(len(items)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            if related(items[i], items[j]):
                parent[find(i)] = find(j)
    groups: dict[int, list[Finding]] = defaultdict(list)
    for i, item in enumerate(items):
        groups[find(i)].append(item)
    return list(groups.values())
