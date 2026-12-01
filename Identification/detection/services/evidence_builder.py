"""בניית התשובות לבקרה מתוך ההחלטה: ראיות, רצף אירועים, הסבר (reason) ושני פורמטים:

1. build_contract() – DETECTION לפי החוזה המשותף (6 שדות בדיוק) → POST /detect
2. build_report()   – דוח ניתוח מלא (נקודת כניסה, רצף, תוצאות כל מנוע) → POST /detect/analysis
אין כאן החלטות – רק ניסוח. אין המצאת ראיות: כל event_id מגיע מממצא אמיתי.
"""
from __future__ import annotations

from datetime import datetime

from engine.decision_engine import ClusterDecision, Decision
from engine.models import ContextItem, EngineResult, Event, Finding, unique
from utils.time_utils import to_iso_z

VERDICT_HE = {"attack": "חשד לתקיפה", "fault": "תקלה טכנית", "normal": "פעילות תקינה"}
# מה מומלץ לבקרה לעשות הלאה (המחקר עצמו – באחריות Investigate)
NEXT_STEP = {"attack": "investigation", "fault": "maintenance",
             "needs_review": "monitor", "clear": "none", "no_data": "check_data_flow"}


def describe_event(e: Event) -> str:
    """תיאור קצר בעברית של אירוע בודד (לרצף האירועים)."""
    d = e.details
    comp = e.component_id or "?"
    texts = {
        "LOGIN_FAILED": f"ניסיון התחברות כושל ל-{comp}" + (f" (משתמש {d['user']})" if d.get("user") else ""),
        "LOGIN": f"התחברות מוצלחת ל-{comp}" + (f" (משתמש {d['user']})" if d.get("user") else ""),
        "CONFIG_CHANGE": f"{e.actor or '?'} שינה {d.get('param', 'הגדרה')} ב-{comp}: {d.get('old')} → {d.get('new')}",
        "CONTENT_CHANGE": f"{e.actor or '?'} שינה תוכן ב-{comp}" + (f": \"{d['new_text']}\"" if d.get("new_text") else ""),
        "NETWORK": f"{comp} → {d.get('dst_component') or d.get('dst_ip') or '?'}"
                   + (f" פורט {d['dst_port']}" if d.get("dst_port") is not None else ""),
        "STATUS": f"{comp} מדווח מצב {d.get('status', '?')}",
        "HEALTH": f"{comp} דיווח תקינות" + (f", סוללה {d['battery']}%" if d.get("battery") is not None else ""),
    }
    return texts.get(e.event_type, f"{e.source}: {e.event_type} ב-{comp}")


def _finding_dict(f: Finding) -> dict:
    return {"rule_id": f.rule_id, "kind": f.kind, "category": f.category, "weight": round(f.weight, 2),
            "components": f.components, "event_ids": f.event_ids, "description": f.description,
            "first_time": to_iso_z(f.first_time), "last_time": to_iso_z(f.last_time)}


def _engine_dict(r: EngineResult) -> dict:
    return {"checks_run": unique(r.checks_run), "skipped_missing_data": r.skipped, "notes": r.notes,
            "findings": [_finding_dict(f) for f in r.findings]}


def _context_dict(c: ContextItem) -> dict:
    return {"event_id": c.event.event_id, "source": c.event.source, "event_type": c.event.event_type,
            "component_id": c.event.component_id, "time": to_iso_z(c.event.time), "role": c.role,
            "description": c.description, "linked_to": c.cluster_id, "link": c.link,
            "counted_as_evidence": c.role == "corroboration" and c.weight > 0}


class EvidenceBuilder:
    def __init__(self, graph, events: list[Event]):
        self.graph = graph
        self.events = {e.event_id: e for e in events}

    # ------------------------------------------------------------------ עזר
    def _sorted_ids(self, ids) -> list[str]:
        known = [i for i in unique(ids) if i in self.events]
        return sorted(known, key=lambda i: (self.events[i].time, i))

    def evidence_ids(self, d: ClusterDecision | None) -> list[str]:
        if d is None:
            return []
        ids = [i for g in d.groups for i in g.event_ids]
        ids += [c.event.event_id for c in d.corroboration]
        return self._sorted_ids(ids)

    def components(self, d: ClusterDecision | None) -> list[str]:
        if d is None:
            return []
        return [c for c in d.cluster.components if self.graph.exists(c)]

    @staticmethod
    def _short(d: ClusterDecision) -> str:
        comps = ", ".join(d.cluster.components[:4])
        main = max(d.groups, key=lambda g: g.weight).main.description if d.groups else ""
        return f"{VERDICT_HE[d.verdict]} ב-{comps}: {main}"

    # ------------------------------------------------------------------ reason
    def reason(self, decision: Decision, intake_notes: list[str], missing: list[str],
               context: list[ContextItem]) -> str:
        p = decision.primary
        parts: list[str] = []
        if p is None:
            parts.append("אין אירועים בחלון – אי אפשר לקבוע שהכל תקין" if decision.status == "no_data"
                         else "לא זוהו חריגות, תקלות או פעילות חשודה בחלון")
        elif p.verdict == "attack":
            steps = [g.main.description for g in sorted(p.groups, key=lambda g: g.first_time)
                     if g.kind in ("attack_indicator", "suspicious")]
            parts.append(f"{VERDICT_HE['attack']} ({decision.severity}): " + "; ".join(steps[:5]))
            if p.entry_point:
                parts.append(f"נקודת כניסה אפשרית: {p.entry_point['component_id']}")
            if p.corroboration:
                parts.append("חיזוק חיצוני: " + "; ".join(c.description for c in p.corroboration))
            parts.append(f"כלל ההחלטה: {p.rule_applied}")
        elif p.verdict == "fault":
            parts.append(f"{VERDICT_HE['fault']} ({decision.severity}): " +
                         "; ".join(g.main.description for g in p.fault_groups[:4]))
            soft = [g.main.description for g in p.independent_groups]
            if soft:
                parts.append("אינדיקציות חשודות שנשמרו (לא מספיקות למתקפה): " + "; ".join(soft[:3]))
        else:
            descs = [g.main.description for g in p.groups][:4]
            if p.status == "needs_review":
                parts.append("פעילות תקינה, עם אינדיקציות לבדיקה: " + "; ".join(descs))
            else:
                parts.append("לא זוהתה פעילות חריגה משמעותית" + (f" (חריגות חלשות: {'; '.join(descs)})" if descs else ""))
            parts.append(p.rule_applied)
            if p.explanations:
                parts.append("הסבר חיצוני: " + "; ".join(c.description for c in p.explanations))

        legit = [c for c in context if c.role == "legitimate"]
        if legit:
            # gen שולח בקשות תיעדוף רגילות כל הזמן – אותו משפט פעם אחת, עם מונה
            counts: dict[str, int] = {}
            for c in legit:
                counts[c.description] = counts.get(c.description, 0) + 1
            parts.append("לא נספר כראיה: " + "; ".join(
                d if n == 1 else f"{d} (×{n})" for d, n in counts.items()))
        others = [d for d in decision.all if d is not p and d.verdict != "normal"]
        if others:
            parts.append("בנוסף, אירוע נפרד: " + "; ".join(
                f"{self._short(d)} ({', '.join(self.evidence_ids(d)[:3])})" for d in others))
        if intake_notes:
            parts.append("קליטה: " + "; ".join(intake_notes))
        if missing:
            parts.append("לא נבדק בגלל מידע חסר: " + "; ".join(missing[:4]))
        return ". ".join(parts) + "."

    # ------------------------------------------------------------------ חוזה
    def build_contract(self, detection_id: str, decision: Decision, reason: str) -> dict:
        p = decision.primary
        return {"detection_id": detection_id, "verdict": decision.verdict,
                "confidence": round(float(decision.confidence), 2),
                "components": self.components(p), "evidence": self.evidence_ids(p), "reason": reason}

    # ------------------------------------------------------------------ דוח מלא
    def build_report(self, detection_id: str, window: tuple[datetime, datetime], decision: Decision,
                     reason: str, results: dict[str, EngineResult], context: list[ContextItem],
                     intake: dict, missing: list[str], collector) -> dict:
        p = decision.primary
        affected = self.components(p)
        evidence = []
        if p:
            for g in sorted(p.groups, key=lambda g: g.first_time):
                evidence.append({"type": g.main.category, "kind": g.kind,
                                 "engines": unique(f.engine for f in g.findings),
                                 "component_id": g.components[0] if g.components else None,
                                 "components": g.components, "description": g.main.description,
                                 "supporting": [f.description for f in g.findings if f is not g.main],
                                 # האירועים שהראיה הזו מוסיפה; כל השרשרת – ב-chain_event_ids
                                 "event_ids": self._sorted_ids(t for f in g.findings for t in f.trigger_event_ids),
                                 "chain_event_ids": self._sorted_ids(g.event_ids), "weight": round(g.weight, 2)})
            for c in p.corroboration:
                evidence.append({"type": "external_corroboration", "kind": "context", "engines": ["context"],
                                 "component_id": c.event.component_id, "components": [],
                                 "description": c.description, "supporting": [],
                                 "event_ids": [c.event.event_id], "chain_event_ids": [c.event.event_id],
                                 "weight": round(c.weight, 2)})

        sequence = [{"time": to_iso_z(self.events[i].time), "event_id": i,
                     "component_id": self.events[i].component_id, "event_type": self.events[i].event_type,
                     "description": describe_event(self.events[i])}
                    for i in self.evidence_ids(p) if self.events[i].source not in ("waze", "police", "mda")]

        related = []
        if affected:
            collected = collector.collect(affected)
            seen = set(affected)
            for comp in affected:
                for dep in sorted(self.graph.dependents(comp) - seen):
                    seen.add(dep)
                    related.append({"component_id": dep, "relation": "depends_on",
                                    "reason": f"תלוי ב-{', '.join(self.graph.depends_on(dep))} – עלול להיפגע "
                                              f"({', '.join(self.graph.services_of(dep))})"})
            for nid in sorted(set(collected.neighbors) - seen):
                related.append({"component_id": nid, "relation": "neighbor",
                                "reason": f"שכן בגרף עם {len(collected.neighbors[nid])} אירועים בחלון, ללא ממצא"})

        others = [{"verdict": d.verdict, "status": d.status, "severity": d.severity, "confidence": d.confidence,
                   "components": [c for c in d.cluster.components if self.graph.exists(c)],
                   "summary": self._short(d), "event_ids": self.evidence_ids(d)}
                  for d in decision.all if d is not p]

        status = decision.status
        summary = (self._short(p) if p else
                   ("אין אירועים בחלון" if status == "no_data" else "לא זוהתה פעילות חריגה"))
        roles: dict[str, int] = {}
        for c in context:
            roles[c.role] = roles.get(c.role, 0) + 1
        analysis = {name: _engine_dict(r) for name, r in results.items()}
        analysis["intake"] = intake
        analysis["correlation"]["clusters"] = [
            {"cluster_id": d.cluster.cluster_id, "verdict": d.verdict, "score": round(d.score, 2),
             "components": d.cluster.components, "findings": len(d.cluster.findings)} for d in decision.all]
        analysis["context"] = {"items": len(context), "by_role": roles}
        analysis["decision"] = {
            "rule_applied": p.rule_applied if p else None,
            "score": round(p.score, 2) if p else 0.0,
            "independent_evidence": len(p.independent_groups) if p else 0,
            "attack_indicators": len(p.attack_groups) if p else 0,
            "fault_evidence": len(p.fault_groups) if p else 0,
        }
        return {
            "detection_id": detection_id, "verdict": decision.verdict, "status": status,
            "severity": decision.severity, "confidence": round(float(decision.confidence), 2),
            "summary": summary,
            "window": {"start": to_iso_z(window[0]), "end": to_iso_z(window[1])},
            "entry_point": p.entry_point if p else None,
            "affected_components": affected, "related_components": related,
            "evidence": evidence, "attack_sequence": sequence,
            "external_context": [_context_dict(c) for c in context],
            "other_incidents": others,
            "engines_run": list(results.keys()) + ["context", "decision"],
            "analysis": analysis, "missing_information": missing,
            "reasoning": reason,
            "recommended_next_step": NEXT_STEP.get(decision.verdict) or NEXT_STEP[status],
        }
