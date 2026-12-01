"""ניתוח הקשר חיצוני: עירייה (עבודות/תחזוקה), Waze, משטרה ומד"א.

לכל דיווח חיצוני נקבע תפקיד (role):
- explanation   – פעילות מתוכננת שיכולה להסביר שינוי (עבודות בכביש). מחליש חשד "רך" בלבד.
- corroboration – דיווח שסותר את מה שהמערכת מציגה ("השלט מראה סגור אבל הכביש פתוח").
                  מחזק חשד קיים – רק אם כבר יש אינדיקטור התקפי.
- impact        – השפעה בשטח (עומס, תאונה). מעלה חומרה, לא חשד.
- legitimate    – פעילות תקינה (בקשת תיעדוף שאושרה). לעולם לא נספרת כראיה.
- info          – מידע כללי.
עיקרון: מידע חיצוני הוא הקשר – לא הוכחה לפריצה.
"""
from __future__ import annotations

from engine.models import Cluster, ContextItem, Event, Kind
from services.event_utils import lower_str

class ContextAnalyzer:
    def __init__(self, graph, config: dict, external_sources: set[str]):
        self.graph = graph
        self.cfg = config
        self.external_sources = external_sources
        self.explain_types = set(config["explanation"]["event_types"])

    def is_context_event(self, e: Event) -> bool:
        return e.source in self.external_sources or e.event_type in self.explain_types

    def classify(self, e: Event) -> tuple[str, str]:
        """מחזיר (role, הסבר) לדיווח בודד – בלי קשר לאשכול."""
        exp, cor, leg, imp = (self.cfg[k] for k in ("explanation", "corroboration", "legitimate", "impact"))
        values = {lower_str(e.details.get(f)) for f in exp["fields"]}
        where = e.component_id or e.details.get("location") or e.details.get("street") or "מיקום לא ממופה"

        if e.event_type in leg["event_types"]:
            result = next((lower_str(e.details.get(f)) for f in leg["result_fields"] if e.details.get(f)), None)
            if result in leg["ok_values"] or result is None:
                return "legitimate", f"בקשת תיעדוף של {e.source} ב-{where} – פעילות חירום תקינה, לא ראיה"
            return "impact", f"בקשת תיעדוף ב-{where} נכשלה ({result}) – פגיעה אפשרית בשירותי חירום"
        if e.event_type in exp["event_types"] or values & set(exp["values"]):
            return "explanation", f"דיווח על פעילות מתוכננת ב-{where} ({e.event_type})"
        text = " ".join(str(e.details.get(f, "")) for f in cor["text_fields"]).lower()
        cor_values = {lower_str(e.details.get(f)) for f in cor["fields"]}
        if any(k.lower() in text for k in cor["keywords"]) or cor_values & set(cor["values"]):
            return "corroboration", f"דיווח {e.source} שסותר את מה שהמערכת מציגה: \"{text.strip()[:80]}\""
        if e.event_type in imp["event_types"]:
            detail = e.details.get("alert_type") or e.details.get("report_type") or e.event_type
            return "impact", f"דיווח {e.source} על השפעה בשטח ב-{where}: {detail}"
        return "info", f"דיווח {e.source} ({e.event_type}) ב-{where}"

    def analyze(self, clusters: list[Cluster], events: list[Event]) -> list[ContextItem]:
        """משייך כל דיווח חיצוני לאשכול הרלוונטי (אם יש) ומחזיר את כל פריטי ההקשר."""
        window = self.cfg["context_window_seconds"]
        items: list[ContextItem] = []
        for e in events:
            if not self.is_context_event(e):
                continue
            role, text = self.classify(e)
            item = ContextItem(event=e, role=role, description=text)
            best = None
            for cluster in clusters:
                link = self._link(e, cluster, window)
                if link:
                    score = (_rank(link), _strength(cluster))
                    if best is None or score > best[2]:
                        best = (cluster, link, score)
            if best:
                cluster, link, _ = best
                item.cluster_id, item.link = cluster.cluster_id, link
                if role == "corroboration" and self._can_corroborate(cluster):
                    factor = self.cfg["unmapped_link_factor"] if link == "time" else 1.0
                    item.weight = self.cfg["corroboration"]["weight"] * factor
                elif role == "corroboration":
                    item.role = "info"
                    item.description += " (אין פעילות חשודה שהדיווח מחזק)"
                cluster.context.append(item)
            items.append(item)
        return items

    def _link(self, e: Event, cluster: Cluster, window: float) -> str | None:
        start, end = cluster.first_time, cluster.last_time
        near = -window <= (e.time - start).total_seconds() and (e.time - end).total_seconds() <= window
        if not near:
            return None
        comps = set(cluster.components)
        if e.component_id in comps:
            return "component"
        neighbors = set().union(*(self.graph.neighbors(c) for c in comps)) if comps else set()
        if e.component_id in neighbors:
            return "neighbor"
        if e.component_id is None:
            return "time"
        return None

    @staticmethod
    def _can_corroborate(cluster: Cluster) -> bool:
        """דיווח סותר מחזק רק אשכול שיש בו אינדיקטור התקפי."""
        return cluster.has_kind(Kind.ATTACK_INDICATOR)


def _strength(cluster: Cluster) -> int:
    """כשדיווח מתאים לכמה אשכולות – מעדיפים את החשוד ביותר."""
    return max(Kind.PRIORITY[f.kind] for f in cluster.findings)


def _rank(link: str) -> int:
    return {"component": 3, "neighbor": 2, "time": 1}[link]
