"""
התזמור של רכיב הבלימה. כל שלב נמצא במודול משלו:
  incidents.py     ניהול אירועים, ממצאים, מזהי חלופות, ייחוס IP
  candidates.py    חלופות ישימות
  impact.py        השפעה על שירותים (על בסיס graph.py)
  assessment.py    stops_threat ו-risk
  ranking.py       דירוג, המלצה ו-reason לפי חוקים (גם הגיבוי של ה-AI)
  ai_interface.py  הממשק המאובטח ל-AI של חגית
  policy.py        כל ההנחות העסקיות

הגרף והמנתח נבנים פעם אחת, באתחול. אין שליחה אמיתית למחולל: GenClient ב-dry_run.
"""
import copy
import hashlib
import json
import logging
import threading
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from typing import Any
from pathlib import Path

from services.common.schemas import Action, ActionMode, Finding, Investigation
from services.contain.ai_interface import (
    AIAdviceError,
    AIAdvisor,
    apply_ai_advice,
    build_ai_request,
    is_recommendable,
)
from services.contain.assessment import assess_risk, assess_stops_threat, full_stop_blockers
from services.contain.candidates import generate_candidates
from services.contain.gen_client import GenClient, GenClientError
from services.contain.graph import DependencyGraph
from services.contain.impact import ImpactAnalyzer
from services.contain.incidents import (
    NO_RESEND_STATUSES,
    ApprovalRecord,
    ExecutionRecord,
    IncidentContext,
    IncidentState,
    IncidentStore,
    OptionRecord,
    build_context,
)
from services.contain.models import Approve
from services.contain.persistence import SQLiteIncidentStore
from services.contain.policy import DEFAULT_POLICY, RISK_RANK, ContainPolicy
from services.contain.ranking import OptionRanker, RuleBasedRanker, ScoredOption, build_reason

logger = logging.getLogger("contain.service")


class ExecutionNotAllowed(ValueError):
    """ניסיון לבצע חלופה שלא קיימת, שכבר לא עדכנית, בלי אישור תקף, או שאסור לבצע."""


class ApprovalRejected(ValueError):
    """אישור שלא התקבל: מקור לא מהימן, חלופה לא קיימת או לא עדכנית, או כבר בוצעה."""


def option_fingerprint(incident_id: str, option: ScoredOption) -> str:
    """גרסת החלופה. משתנה אם משהו שהמפעיל אישר על סמכו משתנה."""
    data = [incident_id, option.option_id, option.candidate.action, option.candidate.target,
            option.risk, option.stops_threat, list(option.impact.service_impact), option.executable]
    return hashlib.sha256(json.dumps(data, ensure_ascii=False).encode()).hexdigest()[:16]


def stable_action_id(incident_id: str, action: str, target: str) -> str:
    """
    action_id דטרמיניסטי: אותה פעולה פיזית (אירוע, פעולה, יעד) מקבלת תמיד אותו מזהה,
    גם אחרי הפעלה מחדש של השירות. כך המחולל יכול לזהות כפילות (דורש תיאום, G7).
    """
    digest = hashlib.sha256(f"{incident_id}|{action}|{target}".encode()).hexdigest()[:12]
    return f"act-{digest}"


class ContainService:
    def __init__(
        self,
        assets: dict[str, dict[str, Any]],
        options_contract: dict[str, Any],
        gen_client: GenClient,
        policy: ContainPolicy = DEFAULT_POLICY,
        ranker: OptionRanker | None = None,
        ai_advisor: AIAdvisor | None = None,
        db_path: Path | None = None,
        single_proposal: bool = False,
    ) -> None:
        self.assets = assets
        # The API publishes only the selected option; internal analysis keeps every candidate.
        self._single_proposal = single_proposal
        self._published: dict[str, tuple[str, str]] = {}
        self.policy = policy
        self.graph = DependencyGraph(assets)              # נבנה פעם אחת
        self.impact = ImpactAnalyzer(self.graph, policy)  # מטמון השפעות
        self._rule_ranker = RuleBasedRanker(policy)       # הגיבוי, תמיד קיים
        self.ranker: OptionRanker = ranker or self._rule_ranker
        self.ai_advisor = ai_advisor                      # None = רק חוקים
        self.gen_client = gen_client
        if db_path is not None and not gen_client.dry_run:
            raise ValueError("Persistent containment demo requires dry_run")
        self.store = SQLiteIncidentStore(db_path) if db_path is not None else IncidentStore()
        self._persistent = db_path is not None
        # Restored snapshots are historical: recompute using today's assets/policy,
        # and require a new approval before any previously unexecuted action.
        self._needs_refresh = set(self.store.all()) if self._persistent else set()
        self._session_approvals: set[tuple[str, str]] = set()
        self._asset_ips = {a["ip"] for a in assets.values() if isinstance(a.get("ip"), str)}
        # מגן על מעברי מצב (חישוב, אישור, סימון pending). השליחה עצמה מחוץ לנעילה.
        self._lock = threading.RLock()
        # סדר המפתחות נלקח מ-07_options.json, כדי שהפלט יתאים לחוזה בדיוק
        self._top_keys = list(options_contract)
        self._option_keys = list(options_contract["options"][0])

    def _save(self, state: IncidentState) -> None:
        if isinstance(self.store, SQLiteIncidentStore):
            self.store.save(state)

    # ---------- ממשק מול ה-endpoints ----------
    def handle_finding(self, finding: Finding) -> None:
        """ממצא חלקי: נשמר בלי כפילויות, והחלופות של האירוע מחושבות מחדש."""
        with self._lock:
            if self.store.add_finding(finding) or finding.incident_id in self._needs_refresh:
                state = self.store.get(finding.incident_id)
                if self._single_proposal:
                    self._invalidate_publication(state.incident_id)
                self._recompute(state)
                self._save(state)
                self._needs_refresh.discard(state.incident_id)

    def build_options(self, investigation: Investigation) -> dict[str, Any]:
        """חקירה מלאה: מעדכנת את האירוע ומחזירה OPTIONS לפי החוזה."""
        with self._lock:
            state = self.store.set_investigation(investigation)
            if self._single_proposal:
                self._invalidate_publication(state.incident_id)
            result = self._recompute(state)
            self._save(state)
            self._needs_refresh.discard(state.incident_id)
            if self._single_proposal and result["options"]:
                oid = result["options"][0]["option_id"]
                self._published[state.incident_id] = (oid, state.option_records[oid].fingerprint)
            return copy.deepcopy(result)

    def _invalidate_publication(self, incident_id: str) -> None:
        self._published.pop(incident_id, None)
        self._session_approvals = {key for key in self._session_approvals if key[0] != incident_id}

    def get_options(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            state = self.store.get(incident_id)
            if incident_id in self._needs_refresh:
                return None
            return copy.deepcopy(state.options) if state and state.options else None

    @property
    def findings_by_incident(self) -> dict[str, list[Finding]]:
        return {iid: list(s.findings.values()) for iid, s in self.store.all().items()}

    # ---------- אישור וביצוע (תשתית; השליחה ב-dry_run) ----------
    def _current_option(self, incident_id: str, option_id: str,
                        error: type[ValueError]) -> tuple[IncidentState, OptionRecord]:
        """האירוע קיים, והחלופה שייכת לו ונמצאת ברשימה העדכנית שלו."""
        state = self.store.get(incident_id)
        if state is None:
            raise error(f"unknown incident {incident_id}")
        if incident_id in self._needs_refresh:
            raise error(f"{incident_id} must be refreshed after restart")
        if option_id not in state.option_records:
            raise error(f"{option_id} is not a current option of {incident_id}")
        record = state.option_records[option_id]
        if self._single_proposal and (not record.recommended or
                self._published.get(incident_id) != (option_id, record.fingerprint)):
            raise error(f"{option_id} is not the current published recommendation of {incident_id}")
        return state, record

    def get_option_version(self, incident_id: str, option_id: str) -> str:
        """הגרסה הנוכחית של חלופה. הבקרה יכולה להעביר אותה עם האישור (option_version)."""
        with self._lock:
            return self._current_option(incident_id, option_id, ExecutionNotAllowed)[1].fingerprint

    def is_auto_eligible(self, record: OptionRecord) -> bool:
        """
        ביצוע אוטומטי: כבוי במדיניות (החלטה פתוחה 1). גם כשיופעל: רק חלופה שהחוקים
        המליצו עליה (לא AI בלבד), עם חקירה מלאה, מידע שלם, ניתנת לביצוע, ובסיכון נמוך.
        """
        return (self.policy.auto_execution_enabled
                and record.recommended
                and record.rule_recommended
                and record.executable
                and record.confirmed
                and not record.incomplete
                and record.stops_threat != "none"
                and RISK_RANK[record.risk] <= RISK_RANK[self.policy.auto_execution_max_risk])

    def receive_approval(self, approve: dict[str, Any] | Approve, source: str,
                         option_version: str | None = None) -> ApprovalRecord:
        """
        ממשק פנימי לקבלת אישור מהבקרה. approve = גוף 03_approve.json.
        source = מי מעביר את האישור (חייב להיות ב-policy.trusted_approval_sources).
        option_version = הגרסה שהמפעיל ראה (אם הבקרה מעבירה אותה); אם לא תואמת, האישור נדחה.
        האישור נקשר לגרסה הנוכחית של החלופה. הוא לא מבצע כלום.
        """
        approval = approve if isinstance(approve, Approve) else Approve.model_validate(approve)
        if source not in self.policy.trusted_approval_sources:
            raise ApprovalRejected(f"approval source {source!r} is not trusted")
        with self._lock:
            state, record = self._current_option(approval.incident_id, approval.option_id,
                                                 ApprovalRejected)
            if not record.executable:
                raise ApprovalRejected(f"{record.option_id} cannot be executed: {record.blocked_reason}")
            if option_version is not None and option_version != record.fingerprint:
                raise ApprovalRejected(f"{record.option_id} changed since the operator saw it")
            existing = state.executions.get(stable_action_id(state.incident_id, record.action, record.target))
            if existing is not None and existing.status in NO_RESEND_STATUSES:
                raise ApprovalRejected(f"{record.option_id} was already sent ({existing.status})")
            approval_record = ApprovalRecord(
                incident_id=state.incident_id, option_id=record.option_id,
                approved_by=approval.approved_by, source=source,
                option_fingerprint=record.fingerprint, received_at=datetime.now(timezone.utc))
            state.approvals[record.option_id] = approval_record
            self._save(state)
            self._session_approvals.add((state.incident_id, record.option_id))
            return approval_record

    def prepare_action(self, incident_id: str, option_id: str,
                       mode: ActionMode = "approval") -> Action:
        """
        בונה ACTION לפי 08_action.json ורושם ביצוע במצב prepared. לא שולח ולא מסמן כבוצע.
        mode="auto" רק אם is_auto_eligible. קריאה חוזרת מחזירה את אותה פעולה.
        """
        with self._lock:
            state, record = self._current_option(incident_id, option_id, ExecutionNotAllowed)
            execution = self._prepare_locked(state, record, mode)
            self._save(state)
            return execution.action

    def _prepare_locked(self, state: IncidentState, record: OptionRecord,
                        mode: ActionMode) -> ExecutionRecord:
        if not record.executable:
            raise ExecutionNotAllowed(f"{record.option_id} cannot be executed: {record.blocked_reason}")
        if mode == "auto" and not self.is_auto_eligible(record):
            raise ExecutionNotAllowed(f"{record.option_id} may not run without approval")
        action_id = stable_action_id(state.incident_id, record.action, record.target)
        execution = state.executions.get(action_id)
        if execution is not None and execution.status != "prepared":
            return execution
        if execution is None or execution.option_fingerprint != record.fingerprint \
                or execution.action.mode != mode or execution.action.option_id != record.option_id:
            execution = ExecutionRecord(
                action=Action(action_id=action_id, incident_id=state.incident_id,
                              option_id=record.option_id, action=record.action,
                              target=record.target, mode=mode),
                option_fingerprint=record.fingerprint)
            state.executions[action_id] = execution
        return execution

    def execute_option(self, incident_id: str, option_id: str,
                       mode: ActionMode = "approval") -> ExecutionRecord:
        """
        מבצע חלופה: בודק אישור תקף (או זכאות לאוטומטי), מסמן pending, שולח, ושומר תוצאה.
        - פעולה שכבר נשלחה (בכל מצב חוץ מ-prepared) לא נשלחת שוב: מוחזרת הרשומה השמורה.
          action_id נגזר מ-(אירוע, פעולה, יעד), כך שגם גרסה חדשה של אותה חלופה לא תישלח שוב.
        - אין retry אוטומטי, גם לא כשהמצב unknown.
        - שתי קריאות מקבילות: רק אחת עוברת ל-pending ושולחת; השנייה מקבלת את הרשומה.
        - במצב SQLite של הדמו, pending נשמר לפני ביצוע והתוצאה נשמרת אחריו.
          במצב זיכרון בלבד אין הגנה אחרי אתחול. אין הבטחת exactly-once מול מחולל אמיתי.
        """
        with self._lock:
            state, record = self._current_option(incident_id, option_id, ExecutionNotAllowed)
            action_id = stable_action_id(state.incident_id, record.action, record.target)
            existing = state.executions.get(action_id)
            if existing is not None and existing.status in NO_RESEND_STATUSES:
                return existing
            if self._persistent and not self.gen_client.dry_run:
                raise ExecutionNotAllowed("Persistent demo cannot send live actions")
            if mode == "approval":
                approval = state.approvals.get(option_id)
                if approval is None or ((self._persistent or self._single_proposal) and
                        (incident_id, option_id) not in self._session_approvals):
                    raise ExecutionNotAllowed(f"{option_id} has no approval in this session")
                if approval.option_fingerprint != record.fingerprint:
                    raise ExecutionNotAllowed(f"approval of {option_id} is for an older version")
            execution = self._prepare_locked(state, record, mode)
            execution.status = "pending"
            execution.attempts += 1
            self._save(state)  # Commit before the demo execution; failure prevents it.

        try:
            result = self.gen_client.send_action(execution.action)
        except GenClientError as error:
            status, result, message = error.outcome, None, str(error)
        except Exception as error:   # לא ידוע מה קרה בדרך: לא מניחים שלא בוצע
            status, result, message = "unknown", None, f"{type(error).__name__}: {error}"
        else:
            if result is None:
                status, message = "dry_run", None
            else:
                status, message = ("applied" if result.applied else "rejected"), None

        with self._lock:
            execution.status = status
            execution.result = result
            execution.error = message
            self._save(state)
        if status in ("failed", "unknown"):
            logger.warning("Action %s ended %s: %s", execution.action.action_id, status, message)
        return execution

    def get_execution(self, incident_id: str, action_id: str) -> ExecutionRecord | None:
        state = self.store.get(incident_id)
        return state.executions.get(action_id) if state else None

    # ---------- החישוב ----------
    def _recompute(self, state: IncidentState) -> dict[str, Any]:
        ctx = build_context(state, self.policy, self.graph, self._asset_ips)
        scored: list[ScoredOption] = []
        for candidate in generate_candidates(ctx, self.graph, self.policy):
            impact = self.impact.assess(candidate.action, candidate.target, ctx.affected)
            stops = assess_stops_threat(candidate, ctx, impact, self.policy)
            blockers: tuple[str, ...] = ()
            if (candidate.role == "entry" and candidate.action in self.policy.source_cutting_actions
                    and stops != "full"):
                blockers = tuple(full_stop_blockers(candidate, ctx, impact, self.policy))
            # option_id נקבע כאן, לפני כל ranker, כדי שלא יהיה תלוי בסדר שה-ranker מחזיר
            blocked_reason = self.policy.non_executable_actions.get(candidate.action, "")
            scored.append(ScoredOption(candidate=candidate, impact=impact, stops_threat=stops,
                                       risk=assess_risk(impact, self.policy),
                                       option_id=state.option_id_for(candidate.action, candidate.target),
                                       stop_blockers=blockers,
                                       executable=not blocked_reason,
                                       blocked_reason=blocked_reason))

        ranked, recommended = self._rank_safely(state, scored)
        rule_recommended = recommended if self.ranker is self._rule_ranker else \
            self._rule_ranker.pick_recommended(self._rule_ranker.rank(scored))
        reasons = {o.option_id: build_reason(o, ctx, self.graph.component_info) for o in ranked}
        ranked, recommended, explanations = self._apply_ai(state, ctx, ranked, recommended, reasons)

        state.option_records = {
            o.option_id: OptionRecord(
                option_id=o.option_id, action=o.candidate.action, target=o.candidate.target,
                stops_threat=o.stops_threat, risk=o.risk, recommended=o is recommended,
                incomplete=o.impact.incomplete, confirmed=ctx.confirmed,
                fingerprint=option_fingerprint(state.incident_id, o),
                rule_recommended=o is rule_recommended,
                executable=o.executable, blocked_reason=o.blocked_reason)
            for o in ranked
        }
        visible = ([recommended] if recommended is not None else []) if self._single_proposal else ranked
        options = [self._to_contract(o, reasons, explanations, o is recommended) for o in visible]
        result = self._ordered({"incident_id": state.incident_id, "options": options}, self._top_keys)
        state.options = result
        return result

    def _rank_safely(self, state: IncidentState, scored: list[ScoredOption]
                     ) -> tuple[list[ScoredOption], ScoredOption | None]:
        """
        מריץ את ה-OptionRanker (חוקים או חיצוני) ומוודא שהוא רק מסדר ובוחר:
        אותם אובייקטים בדיוק (לא ממציא, לא משמיט, לא מחליף בעותק עם risk אחר),
        והמלצה רק על חלופה מהרשימה שמותר להמליץ עליה. אחרת: RuleBasedRanker.
        """
        def run(ranker: OptionRanker) -> tuple[list[ScoredOption], ScoredOption | None]:
            ordered = list(ranker.rank(list(scored)))
            if len(ordered) != len(scored) or {id(o) for o in ordered} != {id(o) for o in scored}:
                raise ValueError("ranker must return exactly the computed options")
            chosen = ranker.pick_recommended(ordered)
            if chosen is not None and (not any(chosen is o for o in ordered)
                                       or not is_recommendable(chosen, self.policy)):
                raise ValueError("ranker recommended an invalid or unsafe option")
            return ordered, chosen

        if self.ranker is self._rule_ranker:
            state.ranker_status = "rules"
            return run(self._rule_ranker)
        try:
            result = run(self.ranker)
            state.ranker_status = "custom"
            return result
        except Exception as error:   # ranker חיצוני לא מפיל את הבלימה
            state.ranker_status = f"fallback: {error}"
            logger.warning("Ranker rejected for %s: %r", state.incident_id, error)
            return run(self._rule_ranker)

    def _apply_ai(self, state: IncidentState, ctx: IncidentContext, ranked: list[ScoredOption],
                  recommended: ScoredOption | None, reasons: dict[str, str]
                  ) -> tuple[list[ScoredOption], ScoredOption | None, dict[str, str]]:
        """שלב ה-AI. כל כשל (חריגה, תשובה לא תקינה) = התוצאה של החוקים נשארת."""
        if self.ai_advisor is None or not ranked:
            state.ai_status = "disabled" if self.ai_advisor is None else "skipped: no options"
            return ranked, recommended, {}
        request = build_ai_request(ctx, state.investigation, ranked, recommended, self.policy, reasons)
        executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ai-advisor")
        try:
            # עותק: ה-AI לא יכול לשנות את הבקשה המקורית. ההמתנה מוגבלת ב-ai_timeout_sec.
            future = executor.submit(self.ai_advisor.advise, copy.deepcopy(request))
            # wait ולא result(timeout): כך TimeoutError שה-AI עצמו זרק לא נראה כמו חריגת זמן
            done, _ = wait([future], timeout=self.policy.ai_timeout_sec)
            if not done:
                state.ai_status = f"fallback: timeout after {self.policy.ai_timeout_sec}s"
                logger.warning("AI advisor timed out for %s", state.incident_id)
                return ranked, recommended, {}
            advice = future.result()
            new_ranked, new_recommended, explanations = apply_ai_advice(advice, ranked, self.policy)
        except AIAdviceError as error:
            state.ai_status = f"fallback: {error}"
            logger.warning("AI advice rejected for %s: %s", state.incident_id, error)
            return ranked, recommended, {}
        except Exception as error:  # ה-AI הוא קוד חיצוני; שום כשל שלו לא מפיל את הבלימה
            state.ai_status = f"fallback: {type(error).__name__}"
            logger.warning("AI advisor failed for %s: %r", state.incident_id, error)
            return ranked, recommended, {}
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
        state.ai_status = "applied"
        return new_ranked, new_recommended, explanations

    def _to_contract(self, option: ScoredOption, reasons: dict[str, str],
                     explanations: dict[str, str], recommended: bool) -> dict[str, Any]:
        c = option.candidate
        reason = reasons[option.option_id]
        if option.option_id in explanations:
            reason = f"{reason} · AI: {explanations[option.option_id]}"
        values = {
            "option_id": option.option_id,
            "action": c.action,
            "target": c.target,
            "stops_threat": option.stops_threat,
            "service_impact": option.impact.service_impact,
            "risk": option.risk,
            "recommended": recommended,
            "reason": reason,
        }
        return self._ordered(values, self._option_keys)

    @staticmethod
    def _ordered(values: dict[str, Any], keys: list[str]) -> dict[str, Any]:
        """מחזיר בדיוק את מפתחות החוזה, בסדר שלו. מפתח חסר = באג, ולכן KeyError."""
        return {key: values[key] for key in keys}
