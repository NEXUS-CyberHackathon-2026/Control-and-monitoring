"""
ניהול אירועים: ממצאים, חקירות ומזהי חלופות יציבים, לפי incident_id.

עיקרון: חקירה מלאה היא מקור האמת. ממצאים חלקיים נשמרים (בלי כפילויות לפי finding_id)
ומשמשים רק כל עוד אין חקירה, או כתוספת ראיות (כתובות IP). הם אף פעם לא דורסים שדות של החקירה.
"""
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from services.common.schemas import Action, Finding, Investigation
from services.contain.graph import DependencyGraph
from services.contain.models import ActionResult
from services.contain.policy import ContainPolicy

# מצבי ביצוע פנימיים. לא חלק מחוזי ה-JSON.
ExecutionStatus = Literal["prepared", "pending", "applied", "rejected", "failed", "unknown", "dry_run"]
# מצבים שבהם אסור לשלוח שוב את אותה פעולה (אין retry אוטומטי, גם לא ב-unknown)
NO_RESEND_STATUSES: frozenset[str] = frozenset(
    {"pending", "applied", "rejected", "failed", "unknown", "dry_run"})

_IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SENTENCE_SPLIT = re.compile(r"[.;!?\n]+(?:\s|$)")


@dataclass(frozen=True)
class IncidentContext:
    """תמונת המצב שממנה בונים חלופות."""
    incident_id: str
    confirmed: bool                    # True = יש חקירה מלאה
    category: str                      # קטגוריית תקיפה לפי המדיניות
    entry_points: tuple[str, ...]
    affected: tuple[str, ...]
    attacker_ips: tuple[str, ...]      # רק כתובות שמיוחסות לתוקף בקלט עצמו
    attack_path: frozenset[str] = frozenset()       # רכיבים שתלויים בנקודת הכניסה (בגרף)
    unexplained: tuple[str, ...] = ()  # רכיבים מממצאים, מחוץ לנקודת הכניסה, למסלול ולנפגעים
    graph_complete: bool = True        # אין תלויות שבורות ב-assets.json


@dataclass(frozen=True)
class OptionRecord:
    """מה שחושב לכל חלופה, לצורך אישור וביצוע. לא נשלח בחוזה."""
    option_id: str
    action: str
    target: str
    stops_threat: str
    risk: str
    recommended: bool
    incomplete: bool       # חסר מידע בהערכת ההשפעה
    confirmed: bool        # נבנתה מחקירה מלאה
    fingerprint: str = ""          # גרסת החלופה: משתנה אם action/target/risk/stops/השפעה משתנים
    rule_recommended: bool = False # החוקים המליצו (בלי קשר ל-AI)
    executable: bool = True
    blocked_reason: str = ""


@dataclass(frozen=True)
class ApprovalRecord:
    """אישור שהתקבל מהבקרה, קשור לגרסה מסוימת של החלופה."""
    incident_id: str
    option_id: str
    approved_by: str
    source: str
    option_fingerprint: str
    received_at: datetime


@dataclass
class ExecutionRecord:
    """רשומת ביצוע לכל פעולה (לפי action_id). נפרדת מהחלופה ומהאישור."""
    action: Action
    option_fingerprint: str
    status: ExecutionStatus = "prepared"
    result: ActionResult | None = None   # תשובת המחולל, כפי שהתקבלה
    error: str | None = None
    attempts: int = 0


@dataclass
class IncidentState:
    incident_id: str
    findings: dict[str, Finding] = field(default_factory=dict)
    investigation: Investigation | None = None
    option_ids: dict[tuple[str, str], str] = field(default_factory=dict)
    options: dict[str, Any] | None = None   # התוצאה האחרונה שחושבה
    option_records: dict[str, OptionRecord] = field(default_factory=dict)  # רק החלופות הנוכחיות
    approvals: dict[str, ApprovalRecord] = field(default_factory=dict)     # option_id -> אישור אחרון
    executions: dict[str, ExecutionRecord] = field(default_factory=dict)   # action_id -> ביצוע
    ai_status: str = "disabled"            # disabled / applied / fallback: <סיבה>
    ranker_status: str = "rules"           # rules / custom / fallback: <סיבה>

    def option_id_for(self, action: str, target: str) -> str:
        """אותה פעולה על אותו יעד באותו אירוע מקבלת תמיד אותו option_id."""
        key = (action, target)
        if key not in self.option_ids:
            self.option_ids[key] = f"opt-{len(self.option_ids) + 1}"
        return self.option_ids[key]


class IncidentStore:
    def __init__(self) -> None:
        self._incidents: dict[str, IncidentState] = {}

    def get(self, incident_id: str) -> IncidentState | None:
        return self._incidents.get(incident_id)

    def _get_or_create(self, incident_id: str) -> IncidentState:
        return self._incidents.setdefault(incident_id, IncidentState(incident_id))

    def add_finding(self, finding: Finding) -> bool:
        """מוסיף ממצא. מחזיר False אם הוא כפילות זהה (ואז אין מה לחשב מחדש)."""
        state = self._get_or_create(finding.incident_id)
        if state.findings.get(finding.finding_id) == finding:
            return False
        state.findings[finding.finding_id] = finding
        return True

    def set_investigation(self, investigation: Investigation) -> IncidentState:
        """חקירה מלאה חדשה מחליפה את הקודמת של אותו אירוע."""
        state = self._get_or_create(investigation.incident_id)
        state.investigation = investigation
        return state

    def all(self) -> dict[str, IncidentState]:
        return self._incidents


def _cue_matches(token: str, cue: str) -> bool:
    if cue.endswith("-"):                   # תחילית: "מ-203.0.113.7", "ל-השרת"
        return token.startswith(cue)
    return token == cue


def _nearest_cue(window: str, policy: ContainPolicy) -> str | None:
    """הסימון הקרוב ביותר לפני הכתובת: "source", "non_source" או None."""
    lowered = window.lower()
    for phrase in (c for c in policy.ip_source_cues if " " in c):
        if lowered.rstrip().endswith(phrase):
            return "source"
    tokens = [t.strip(":,()[]\"'") for t in lowered.split()]
    for token in reversed(tokens):
        if any(_cue_matches(token, cue) for cue in policy.ip_non_source_cues if " " not in cue):
            return "non_source"
        if any(_cue_matches(token, cue) for cue in policy.ip_source_cues if " " not in cue):
            return "source"
    return None


def _is_attributable(address: str, excluded: set[str]) -> bool:
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    if address in excluded:
        return False
    return not (ip.is_loopback or ip.is_multicast or ip.is_unspecified
                or ip.is_reserved or ip.is_link_local)


def extract_attacker_ips(texts: Iterable[str], excluded: set[str],
                         policy: ContainPolicy) -> tuple[str, ...]:
    """
    כתובת המקור של התוקף, רק כשהראיה מפורשת (התנאים ב-policy.py).
    מחזיר לכל היותר כתובת אחת: אם נמצאה יותר מאחת, לא מנחשים ומחזירים ריק.
    """
    keywords = [k.lower() for k in policy.attacker_ip_keywords]
    found: dict[str, None] = {}        # כתובות עם סימון מקור מפורש
    candidates: set[str] = set()       # כל כתובת אפשרית במשפטים שמדברים על התוקף
    for text in texts:
        for sentence in _SENTENCE_SPLIT.split(text):
            if not any(k in sentence.lower() for k in keywords):
                continue
            for match in _IPV4_PATTERN.finditer(sentence):
                address = match.group()
                if not _is_attributable(address, excluded):
                    continue
                candidates.add(address)
                window = sentence[max(0, match.start() - policy.source_cue_window):match.start()]
                if _nearest_cue(window, policy) == "source":
                    found[address] = None
    # יותר מכתובת אפשרית אחת = לא ברור מי המקור, גם אם רק לאחת יש סימון מקור
    return tuple(found) if len(found) == 1 and len(candidates) == 1 else ()


def build_context(
    state: IncidentState, policy: ContainPolicy, graph: DependencyGraph, asset_ips: set[str]
) -> IncidentContext:
    findings = list(state.findings.values())
    texts = [f.finding for f in findings]
    inv = state.investigation
    graph_complete = not graph.invalid_dependencies

    if inv is not None:
        texts += [inv.summary, *(item.what for item in inv.timeline)]
        entry = (inv.entry_point,) if inv.entry_point in graph else ()
        affected = tuple(c for c in dict.fromkeys(inv.affected_components) if c in graph)
        path = frozenset(c for e in entry for c in graph.find_dependents(e))
        explained = set(entry) | path | set(affected)
        unexplained = tuple(dict.fromkeys(
            f.component_id for f in findings
            if f.component_id in graph and f.component_id not in explained))
        return IncidentContext(
            incident_id=state.incident_id,
            confirmed=True,
            category=policy.classify_attack(inv.attack_type),
            entry_points=entry,
            affected=affected,
            attacker_ips=extract_attacker_ips(texts, asset_ips, policy),
            attack_path=path,
            unexplained=unexplained,
            graph_complete=graph_complete,
        )

    # רק ממצאים חלקיים: הרכיבים שהוזכרו נחשבים חשודים, בלי ודאות
    suspected = tuple(dict.fromkeys(f.component_id for f in findings if f.component_id in graph))
    return IncidentContext(
        incident_id=state.incident_id,
        confirmed=False,
        category="unknown",
        entry_points=suspected,
        affected=(),
        attacker_ips=extract_attacker_ips(texts, asset_ips, policy),
        attack_path=frozenset(c for e in suspected for c in graph.find_dependents(e)),
        graph_complete=graph_complete,
    )
