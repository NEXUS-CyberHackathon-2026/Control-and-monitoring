"""איחוד (late fusion) בין מנוע החוקים למודל החישובי.

  • שניהם מסכימים       → אותה תוצאה, ביטחון משולב: 1-(1-p_rules)(1-p_ml)
  • לא מסכימים, המודל בטוח (≥ סף) → תוצאת המודל, הראיות והרכיבים מהמאפיינים שהכריעו
  • לא מסכימים, המודל לא בטוח     → תוצאת החוקים, הביטחון יורד לפי ההתנגדות של המודל
החוזה (6 שדות) נשמר. ראיות = event_id מתוך החלון בלבד; רכיבים = רק מה שקיים ב-assets.
"""
from __future__ import annotations

from engine.models import unique

VERDICT_HE = {"attack": "חשד למתקפת סייבר", "fault": "תקלה טכנית", "normal": "פעילות תקינה"}


def _ml_sentence(ml) -> str:
    probs = ", ".join(f"{k} {v:.2f}" for k, v in ml.probabilities.items())
    features = "; ".join(f"{f['description']} (z={f['z']:+.1f})" for f in ml.top_features[:4])
    text = (f"מודל חישובי (Random Forest): {VERDICT_HE[ml.verdict]} [{probs}]; "
            f"Isolation Forest: ציון חריגות {ml.anomaly_score:.2f}")
    return text + (f"; מאפיינים מכריעים: {features}" if features else "")


def fuse(contract: dict, ml, graph, override_probability: float) -> dict:
    rules_verdict, rules_conf = contract["verdict"], float(contract["confidence"])
    p_ml = ml.probabilities
    ml_components = [c for c in ml.components if graph.exists(c)]

    if ml.verdict == rules_verdict:
        verdict = rules_verdict
        confidence = 1 - (1 - rules_conf) * (1 - p_ml[verdict])
        components = unique(contract["components"] + ml_components) if verdict != "normal" else contract["components"]
        evidence = unique(contract["evidence"] + ml.evidence) if verdict != "normal" else contract["evidence"]
        how = "החוקים והמודל מסכימים"
    elif ml.confidence >= override_probability:
        verdict = ml.verdict
        confidence = ml.confidence * (1 - 0.3 * rules_conf * (rules_verdict != "normal"))
        if verdict == "normal":
            components, evidence = [], []
        else:
            components = ml_components or contract["components"]
            evidence = ml.evidence or contract["evidence"]
        how = f"המודל הכריע (החוקים אמרו {rules_verdict})"
    else:
        verdict = rules_verdict
        confidence = rules_conf * (1 - 0.5 * (1 - p_ml[rules_verdict]))
        components, evidence = contract["components"], contract["evidence"]
        how = f"החלטת החוקים נשמרה (המודל נטה ל-{ml.verdict} בביטחון נמוך)"

    confidence = round(min(max(confidence, 0.05), 0.99), 2)
    reason = f"[{how}] {_ml_sentence(ml)}. מנוע החוקים: {contract['reason']}"
    return {"detection_id": contract["detection_id"], "verdict": verdict, "confidence": confidence,
            "components": components, "evidence": evidence, "reason": reason}
