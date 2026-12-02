"""המודל החישובי: Random Forest (מסווג normal/fault/attack) + Isolation Forest (גלאי חריגות).

שני אלגוריתמים מוכרים מ-scikit-learn:
  • RandomForestClassifier (Breiman, 2001) – מסווג מפוקח שמאומן על חלונות מתויגים מהמחולל.
    מחזיר הסתברות לכל אחת משלוש התוצאות. הוכח כמדויק בזיהוי תקיפות ב-ICS (למשל Tennessee Eastman).
  • IsolationForest (Liu, Ting & Zhou, 2008) – מאומן על חלונות תקינים בלבד (semi-supervised,
    כמו ב-"Dual Isolation Forests" ל-SWaT/WADI). מודד עד כמה החלון חריג – גם לתרחיש שלא נראה באימון.

ההסבר (explain) – לכל מאפיין: z מול ההתנהגות התקינה × החשיבות שלו ביער; המאפיינים החזקים
נותנים את הראיות (event_id) ואת הרכיבים.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from pathlib import Path

from engine.ml.features import FEATURES, extract

CLASSES = ("normal", "fault", "attack")
# מאפיינים שבהם ערך *נמוך* הוא החריג
LOW_IS_ANOMALOUS = {"min_fps", "min_battery"}

# אילו מאפיינים יכולים לשמש *ראיה* לכל תוצאה. מאפייני ספירה כלליים (events, warnings…) לא נכנסים –
# הם עוזרים לסווג אבל מצביעים על כל האירועים בחלון.
ATTACK_EVIDENCE = {"login_failed", "max_failed_per_ip", "failed_external", "success_external",
                   "success_after_failures", "success_external_no_mfa", "weak_auth_success", "login_from_component",
                   "distinct_failed_users", "privilege_escalation", "net_denied_reset", "log_external_bytes",
                   "log_max_external_flow", "external_flows", "max_ports_per_src", "max_dst_per_src", "unusual_flows",
                   "uncommon_port_flows", "unsafe_green_change", "unknown_plan_change", "unknown_sign_change",
                   "local_change", "change_external_src", "change_by_external_user", "change_by_admin",
                   "config_changes", "content_changes", "police_sign", "waze_heavy"}
FAULT_EVIDENCE = {"net_timeout", "status_degraded", "status_down", "status_error", "error_codes", "max_error_count",
                  "max_cpu", "max_memory", "min_fps", "log_max_latency", "min_battery", "recovery_reasons",
                  "priority_denied", "net_failed"}
EVIDENCE_FEATURES = {"attack": ATTACK_EVIDENCE, "fault": FAULT_EVIDENCE, "normal": set()}

FEATURE_TEXT = {
    "login_failed": "כישלונות התחברות", "max_failed_per_ip": "כישלונות התחברות מאותו IP",
    "failed_external": "כישלונות התחברות מ-IP חיצוני", "success_external": "התחברות מוצלחת מ-IP חיצוני",
    "success_after_failures": "התחברות מוצלחת אחרי רצף כישלונות",
    "success_external_no_mfa": "התחברות חיצונית בלי MFA", "weak_auth_success": "התחברות בסיסמת ברירת מחדל",
    "login_from_component": "התחברות שמקורה ברכיב עירוני (תנועה רוחבית)",
    "privilege_escalation": "הסלמת הרשאות", "net_denied_reset": "חיבורים שנחסמו (denied/reset)",
    "net_timeout": "חיבורים שפג זמנם (timeout)", "log_external_bytes": "נפח מידע שיצא לכתובות חיצוניות",
    "log_max_external_flow": "העברה גדולה לכתובת חיצונית", "max_ports_per_src": "פורטים שונים מאותו מקור (סריקה)",
    "max_dst_per_src": "יעדים שונים מאותו מקור", "unusual_flows": "זרימות רשת לא שגרתיות",
    "uncommon_port_flows": "תקשורת בפורטים לא שגרתיים", "unsafe_green_change": "שינוי זמן ירוק לא בטיחותי",
    "unknown_plan_change": "תוכנית רמזור לא מוכרת", "unknown_sign_change": "הודעה לא מאושרת בשלט",
    "local_change": "שינוי ישירות על הרכיב", "change_external_src": "שינוי ממקור חיצוני",
    "change_by_external_user": "שינוי ע\"י משתמש שהתחבר מבחוץ", "status_degraded": "דיווחי degraded",
    "status_down": "דיווחי down", "status_error": "דיווחי error", "error_codes": "קודי שגיאה",
    "max_cpu": "עומס מעבד", "max_memory": "עומס זיכרון", "min_fps": "ירידה ב-fps", "log_max_latency": "השהיה גבוהה",
    "min_battery": "סוללה חלשה", "recovery_reasons": "דיווחי התאוששות", "heartbeat_unknown_message":
    "השלט ממשיך להציג הודעה לא מאושרת", "heartbeat_unsafe_green": "הרמזור ממשיך בזמן ירוק לא בטיחותי",
    "components_with_problems": "רכיבים בבעיה", "max_waze_level": "רמת עומס ב-Waze", "waze_heavy": "עומסים כבדים",
    "police_sign": "דיווח משטרה על השלט", "priority_denied": "בקשות תיעדוף שנדחו",
}


@dataclass
class MLResult:
    verdict: str
    probabilities: dict
    anomaly_score: float                       # 0 = כמו חלון תקין רגיל, 1 = חריג מכל חלון תקין שנראה
    top_features: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    components: list = field(default_factory=list)

    @property
    def confidence(self) -> float:
        return self.probabilities[self.verdict]

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "confidence": round(self.confidence, 3),
                "probabilities": {k: round(v, 3) for k, v in self.probabilities.items()},
                "anomaly_score": round(self.anomaly_score, 3), "top_features": self.top_features,
                "evidence": self.evidence, "components": self.components}


class MLClassifier:
    def __init__(self, bundle: dict):
        if bundle.get("features") != FEATURES:
            raise ValueError("model was trained on a different feature list – retrain (tools/train_ml.py)")
        self.forest = bundle["random_forest"]
        self.iso = bundle["isolation_forest"]
        self.normal_mean = bundle["normal_mean"]
        self.normal_std = bundle["normal_std"]
        self.normal_iso_scores = bundle["normal_iso_scores"]     # ממוין – לכיול ציון החריגה
        self.importance = dict(zip(FEATURES, self.forest.feature_importances_))
        self.classes = list(self.forest.classes_)
        self.meta = bundle.get("meta", {})

    @classmethod
    def load(cls, path: Path) -> "MLClassifier | None":
        """None אם אין קובץ מודל או ש-scikit-learn לא מותקן – המנוע ממשיך עם החוקים בלבד."""
        if not Path(path).exists():
            return None
        try:
            import joblib  # noqa: PLC0415
        except ImportError:
            return None
        return cls(joblib.load(path))

    def anomaly_percentile(self, iso_score: float) -> float:
        """כמה מהחלונות התקינים באימון היו *פחות* חריגים מהחלון הזה."""
        rank = bisect.bisect_left(self.normal_iso_scores, iso_score)
        return 1.0 - rank / max(len(self.normal_iso_scores), 1)

    def predict(self, events, component_by_ip=None) -> MLResult:
        feats = extract(events, component_by_ip)
        x = [feats.vector()]
        proba = dict(zip(self.classes, self.forest.predict_proba(x)[0]))
        probabilities = {c: float(proba.get(c, 0.0)) for c in CLASSES}
        verdict = max(probabilities, key=probabilities.get)
        anomaly = self.anomaly_percentile(float(self.iso.score_samples(x)[0]))
        top = self.explain(feats)
        evidence, components = [], []
        for item in [t for t in top if t["feature"] in EVIDENCE_FEATURES[verdict]][:6]:
            for eid in feats.events.get(item["feature"], [])[:8]:
                if eid and eid not in evidence:
                    evidence.append(eid)
            for comp in sorted(feats.components.get(item["feature"], ())):
                if comp not in components:
                    components.append(comp)
        return MLResult(verdict, probabilities, anomaly, top, evidence, components)

    def explain(self, feats, min_z: float = 2.0) -> list[dict]:
        out = []
        for i, name in enumerate(FEATURES):
            value = feats.values[name]
            z = (value - self.normal_mean[i]) / self.normal_std[i]
            if name in LOW_IS_ANOMALOUS:
                z = -z
            if z < min_z or not feats.events.get(name):
                continue
            out.append({"feature": name, "description": FEATURE_TEXT.get(name, name), "value": round(value, 3),
                        "normal_mean": round(self.normal_mean[i], 3), "z": round(z, 2),
                        "importance": round(float(self.importance[name]), 4),
                        "weight": round(float(self.importance[name]) * min(z, 10.0), 4)})
        out.sort(key=lambda item: -item["weight"])
        return out[:12]
