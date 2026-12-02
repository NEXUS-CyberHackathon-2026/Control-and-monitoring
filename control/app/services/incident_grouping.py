"""קיבוץ זיהויים לאירועים (B2) – לוגיקה טהורה, בלי מצב ובלי I/O.

הבעיה: הבקרה שולחת לזיהוי חלון של 5 דקות על *כל* אירוע, ולכן תקיפה אחת מזוהה שוב ושוב
(מאות זיהויים). בלי קיבוץ כל זיהוי פותח אירוע חדש ומפעיל חקירה ובלימה.

זיהוי חדש מצורף לאירוע פתוח רק אם כל התנאים מתקיימים:
  חוסמים (כל אחד מספיק כדי *לא* לצרף):
    • תוצאה שונה (attack/fault)
    • פער זמן: סוף החלון החדש רחוק מהפעילות האחרונה באירוע יותר מ-merge_window,
      או שהחלון החדש מתחיל אחרי הפעילות האחרונה (אין חפיפה בזמן)
    • כתובות IP חיצוניות (תוקף) בשני הצדדים – וזרות זו לזו: תוקפים שונים = אירועים שונים
    • קטגוריות בשני הצדדים – וזרות (למשל exfiltration מול tampering, או power מול connectivity)
  נדרשים:
    • לפחות רכיב משותף
    • חפיפת ראיות: חלק מהראיות של הזיהוי החדש שכבר שייכות לאירוע ≥ min_evidence_overlap
אם כמה אירועים מתאימים – נבחר זה עם הציון הגבוה ביותר.

אירוע שנסגר (resolved) – למשל שירות ההתאוששות דיווח "resolved" אבל הסוללה עדיין ריקה והזיהוי ממשיך:
הזיהוי מצורף אליו רק בחפיפת ראיות ≥ 50%, האירוע *לא* נפתח מחדש וההתאוששות לא מופעלת שוב (מניעת הצפה),
ובאירוע נספר detections_after_resolution – כדי שה-UI יציג במפורש שהבעיה נמשכת.

הקטגוריות גסות בכוונה (ראיות החוקים לבדן רועשות): נגזרות גם מהמאפיינים המכריעים של המודל
וגם מסוגי הראיות של מנוע החוקים – רק אלה שמתאימים לתוצאה.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timedelta

# מאפייני המודל (Random Forest) → קטגוריה גסה
ML_FEATURE_CATEGORY = {
    "login_failed": "credential_attack", "max_failed_per_ip": "credential_attack",
    "failed_external": "credential_attack", "success_after_failures": "credential_attack",
    "success_external": "credential_attack", "success_external_no_mfa": "credential_attack",
    "weak_auth_success": "credential_attack", "distinct_failed_users": "credential_attack",
    "privilege_escalation": "privilege_escalation",
    "login_from_component": "lateral_movement", "max_ports_per_src": "lateral_movement",
    "max_dst_per_src": "lateral_movement", "unusual_flows": "lateral_movement",
    "uncommon_port_flows": "lateral_movement", "net_denied_reset": "lateral_movement",
    "log_external_bytes": "exfiltration", "log_max_external_flow": "exfiltration", "external_flows": "exfiltration",
    "unsafe_green_change": "tampering", "unknown_plan_change": "tampering", "unknown_sign_change": "tampering",
    "local_change": "tampering", "change_external_src": "tampering", "change_by_external_user": "tampering",
    "change_by_admin": "tampering", "config_changes": "tampering", "content_changes": "tampering",
    "police_sign": "tampering",
    "status_degraded": "component_failure", "status_down": "component_failure", "status_error": "component_failure",
    "error_codes": "component_failure", "max_error_count": "component_failure",
    "max_cpu": "resource_exhaustion", "max_memory": "resource_exhaustion",
    "min_fps": "stream_degradation", "log_max_latency": "stream_degradation",
    "min_battery": "power", "net_timeout": "connectivity", "net_failed": "connectivity",
}
# סוגי ראיות של מנוע החוקים → קטגוריה גסה, ולאיזו תוצאה הם רלוונטיים
RULE_TYPE_CATEGORY = {
    "attack": {"brute_force": "credential_attack", "suspicious_login": "credential_attack",
               "lateral_chain": "lateral_movement", "compromise_then_lateral": "lateral_movement",
               "communication_after_compromise": "lateral_movement",
               "multi_component_changes": "tampering", "privileged_action_after_compromise": "tampering"},
    "fault": {"component_down": "component_failure", "component_degraded": "component_failure",
              "component_unresponsive": "connectivity", "repeated_fault": "component_failure",
              "shared_dependency_fault": "component_failure", "low_battery": "power"},
}
ATTACK_CATEGORIES = {"credential_attack", "privilege_escalation", "lateral_movement", "exfiltration", "tampering"}
FAULT_CATEGORIES = {"component_failure", "resource_exhaustion", "stream_degradation", "power", "connectivity"}

RESOLVED_MIN_OVERLAP = 0.5

_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]


def is_external_ip(value) -> bool:
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return not any(address in net for net in _PRIVATE)


def categories_from_analysis(verdict: str, analysis: dict | None) -> set[str]:
    """קטגוריות גסות מתוך דוח הזיהוי המלא (אם יש). רק קטגוריות שמתאימות לתוצאה."""
    if not analysis or verdict not in ("attack", "fault"):
        return set()
    allowed = ATTACK_CATEGORIES if verdict == "attack" else FAULT_CATEGORIES
    out = set()
    ml = (analysis.get("analysis") or {}).get("ml") or {}
    for feature in ml.get("top_features") or []:
        category = ML_FEATURE_CATEGORY.get(feature.get("feature"))
        if category in allowed:
            out.add(category)
    for item in analysis.get("evidence") or []:
        category = RULE_TYPE_CATEGORY[verdict].get(item.get("type"))
        if category in allowed:
            out.add(category)
    return out


def external_ips(events) -> set[str]:
    """כתובות חיצוניות שמופיעות בראיות (src_ip / dst_ip) – "זהות התוקף"."""
    out = set()
    for event in events:
        details = event.details if hasattr(event, "details") else event.get("details", {})
        for key in ("src_ip", "dst_ip"):
            if details.get(key) and is_external_ip(details[key]):
                out.add(str(details[key]))
    return out


@dataclass
class DetectionContext:
    detection_id: str
    verdict: str
    window_start: datetime
    window_end: datetime
    components: set[str]
    evidence: set[str]
    categories: set[str] = field(default_factory=set)
    external_ips: set[str] = field(default_factory=set)


@dataclass
class IncidentContext:
    incident_id: str
    verdict: str
    open: bool
    last_event_time: datetime
    components: set[str]
    evidence: set[str]
    categories: set[str]
    external_ips: set[str]


@dataclass
class MatchResult:
    incident_id: str
    score: float
    evidence_overlap: float
    rationale: str


def evaluate(incident: IncidentContext, new: DetectionContext, merge_window: timedelta,
             min_evidence_overlap: float) -> tuple[MatchResult | None, str]:
    """מחזיר (התאמה או None, הסבר). ההסבר נשמר גם כשלא צורף – לשקיפות."""
    if incident.verdict != new.verdict:
        return None, f"different verdict ({incident.verdict} vs {new.verdict})"
    if new.window_end - incident.last_event_time > merge_window:
        return None, "time gap larger than the merge window"
    if new.window_start > incident.last_event_time:
        return None, "detection window does not overlap the incident activity"
    if incident.external_ips and new.external_ips and not (incident.external_ips & new.external_ips):
        return None, "different external IPs (different attacker)"
    if incident.categories and new.categories and not (incident.categories & new.categories):
        return None, (f"different category ({', '.join(sorted(incident.categories))} vs "
                      f"{', '.join(sorted(new.categories))})")
    shared_components = incident.components & new.components
    if not shared_components:
        return None, "no shared component"
    overlap = len(new.evidence & incident.evidence) / max(len(new.evidence), 1)
    # אירוע שנסגר (שירות ההתאוששות דיווח resolved) אבל הזיהוי ממשיך: אותו אירוע – בתנאי מחמיר
    required = min_evidence_overlap if incident.open else max(RESOLVED_MIN_OVERLAP, min_evidence_overlap)
    if overlap < required:
        state = "" if incident.open else " (resolved incident – stricter threshold)"
        return None, f"evidence overlap {overlap:.0%} below {required:.0%}{state}"
    component_jaccard = len(shared_components) / len(incident.components | new.components)
    category_bonus = 0.25 if incident.categories & new.categories else 0.0
    ip_bonus = 0.25 if incident.external_ips & new.external_ips else 0.0
    score = round(overlap + 0.5 * component_jaccard + category_bonus + ip_bonus, 3)
    parts = [f"evidence overlap {overlap:.0%}", f"shared components {', '.join(sorted(shared_components))}"]
    if category_bonus:
        parts.append(f"same category {', '.join(sorted(incident.categories & new.categories))}")
    if ip_bonus:
        parts.append(f"same external IP {', '.join(sorted(incident.external_ips & new.external_ips))}")
    if not incident.open:
        parts.insert(0, "continues after recovery reported resolved")
        score -= 0.5        # עדיפות לאירוע פתוח אם שניהם מתאימים
    return MatchResult(incident.incident_id, score, overlap, "; ".join(parts)), "match"


def best_match(incidents: list[IncidentContext], new: DetectionContext, merge_window: timedelta,
               min_evidence_overlap: float) -> MatchResult | None:
    matches = [m for m, _ in (evaluate(i, new, merge_window, min_evidence_overlap) for i in incidents) if m]
    return max(matches, key=lambda m: m.score) if matches else None
