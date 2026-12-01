"""המנוע המרכזי: מחבר את כל השלבים לבקשה אחת.

intake → (lateral, anomaly, fault, correlation) → חוקי ממצאים → clusters → הקשר חיצוני → החלטה → תשובה

כל הקבצים (assets, baseline, חוקים) נטענים פעם אחת ב-from_config ונשמרים לקריאה בלבד.
analyze() לא שומר שום מצב בין בקשות – כל קריאה בונה את כל אובייקטי העבודה מחדש.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

import config
from engine.anomaly_detection import AnomalyDetector
from engine.context_analyzer import ContextAnalyzer
from engine.correlation_engine import CorrelationEngine
from engine.decision_engine import DecisionEngine
from engine.fault_detection import FaultDetector
from engine.lateral_movement import LateralMovementDetector
from engine.models import unique
from services.baseline_manager import Baseline
from services.component_graph import ComponentGraph
from services.event_collector import EventIndex
from services.event_intake import prepare
from services.evidence_builder import EvidenceBuilder
from services.rule_loader import RuleSet
from utils.time_utils import parse_utc, to_iso_z


class WindowError(ValueError):
    """window_start/window_end לא תקינים."""


@dataclass
class DetectionOutcome:
    contract: dict   # DETECTION – 6 שדות לפי החוזה
    report: dict     # דוח ניתוח מלא


class DetectionEngine:
    def __init__(self, graph: ComponentGraph, baseline: Baseline, rules: RuleSet):
        self.graph = graph
        self.baseline = baseline
        self.rules = rules
        policy = rules.section("policy")
        self.external_sources = set(policy["external_sources"])
        self.known_event_types = set(policy["known_event_types"])
        self.known_sources = set(policy["known_sources"])

        self.lateral = LateralMovementDetector(graph, baseline, rules.section("lateral_movement"))
        self.anomaly = AnomalyDetector(graph, baseline, rules.section("anomaly"))
        self.fault = FaultDetector(graph, baseline, rules.section("faults"))
        self.correlation = CorrelationEngine(graph, rules)
        context_cfg = rules.section("context")
        self.context = ContextAnalyzer(graph, context_cfg, self.external_sources)
        self.decision = DecisionEngine(graph, rules.section("decision"),
                                       context_cfg["explanation"]["reduce_factor"])

    @classmethod
    def from_config(cls, assets_path: Path = config.ASSETS_PATH, baseline_path: Path = config.BASELINE_PATH,
                    rules_dir: Path = config.RULES_DIR) -> "DetectionEngine":
        rules = RuleSet(rules_dir)
        graph = ComponentGraph.from_file(assets_path, rules.section("policy"))
        baseline = Baseline.from_file(baseline_path, graph)
        return cls(graph, baseline, rules)

    # ------------------------------------------------------------------
    def analyze(self, window_start, window_end, raw_events: list) -> DetectionOutcome:
        try:
            start, end = parse_utc(window_start), parse_utc(window_end)
        except ValueError as exc:
            raise WindowError(f"חלון זמן לא תקין: {exc}") from exc
        if end < start:
            raise WindowError("window_end לפני window_start")

        # 1. קליטה
        events, intake = prepare(start, end, raw_events, self.graph, self.known_event_types, self.known_sources)
        internal = [e for e in events if not self.context.is_context_event(e)]

        # 2. ארבעת המנועים על אירועי המערכת (דיווחים חיצוניים מטופלים כהקשר)
        results = {
            "lateral_movement": self.lateral.run(internal),
            "anomaly_detection": self.anomaly.run(internal, (end - start).total_seconds()),
            "fault_detection": self.fault.run(internal, start, end),
            "correlation": self.correlation.run(internal),
        }
        findings = [f for r in results.values() for f in r.findings]

        # 3. שיתוף מידע בין המנועים: חוקים על ממצאים, ואז קיבוץ לאשכולות
        combined = self.correlation.correlate_findings(findings)
        results["correlation"].findings += combined
        clusters = self.correlation.build_clusters(findings + combined)

        # 4. הקשר חיצוני (עירייה/Waze/משטרה/מד"א)
        context = self.context.analyze(clusters, events)

        # 5. החלטה
        missing = unique(s for r in results.values() for s in r.skipped)
        decision = self.decision.decide(clusters, len(missing), has_events=bool(events))

        # 6. תשובה
        detection_id = self._detection_id(start, end, events)
        builder = EvidenceBuilder(self.graph, events)
        reason = builder.reason(decision, intake.notes(), missing, context)
        contract = builder.build_contract(detection_id, decision, reason)
        report = builder.build_report(detection_id, (start, end), decision, reason, results, context,
                                      intake.to_dict(), missing,
                                      EventIndex(events, self.graph, self.external_sources))
        return DetectionOutcome(contract=contract, report=report)

    @staticmethod
    def _detection_id(start, end, events) -> str:
        """מזהה דטרמיניסטי: אותה בקשה → אותו מזהה. בלי מונה גלובלי (בידוד בין בקשות)."""
        raw = "|".join([to_iso_z(start), to_iso_z(end)] + sorted(e.event_id for e in events))
        return "det-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
