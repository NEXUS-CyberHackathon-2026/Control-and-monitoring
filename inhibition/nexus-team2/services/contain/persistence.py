"""Local SQLite snapshots for the containment demo. No external dependencies.

One service process per DB is supported. Compare-and-swap revisions prevent a
stale second process from overwriting a committed snapshot. Fail closed on I/O
errors; do not continue using uncommitted in-memory state.
"""
import json
import sqlite3
from contextlib import closing
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from services.common.schemas import Action, Finding, Investigation
from services.contain.incidents import (
    ApprovalRecord, ExecutionRecord, IncidentState, IncidentStore, OptionRecord,
    NO_RESEND_STATUSES,
)
from services.contain.models import ActionResult


class PersistenceError(RuntimeError):
    """Storage is unavailable or the snapshot was modified by another process."""


def encode(state: IncidentState) -> str:
    return json.dumps({
        "incident_id": state.incident_id,
        "findings": {k: v.model_dump(mode="json") for k, v in state.findings.items()},
        "investigation": state.investigation.model_dump(mode="json") if state.investigation else None,
        "option_ids": [[a, t, oid] for (a, t), oid in state.option_ids.items()],
        "options": state.options,
        "option_records": {k: asdict(v) for k, v in state.option_records.items()},
        "approvals": {k: {**asdict(v), "received_at": v.received_at.isoformat()}
                      for k, v in state.approvals.items()},
        "executions": {k: {
            "action": v.action.model_dump(mode="json"),
            "option_fingerprint": v.option_fingerprint,
            "status": v.status,
            "result": v.result.model_dump(mode="json") if v.result else None,
            "error": v.error, "attempts": v.attempts,
        } for k, v in state.executions.items()},
        "ai_status": state.ai_status, "ranker_status": state.ranker_status,
    }, ensure_ascii=False, allow_nan=False)


def decode(payload: str) -> IncidentState:
    data = json.loads(payload)
    state = IncidentState(incident_id=data["incident_id"])
    state.findings = {k: Finding.model_validate(v) for k, v in data["findings"].items()}
    if data["investigation"] is not None:
        state.investigation = Investigation.model_validate(data["investigation"])
    state.option_ids = {(a, t): oid for a, t, oid in data["option_ids"]}
    state.options = data["options"]
    state.option_records = {k: OptionRecord(**v) for k, v in data["option_records"].items()}
    state.approvals = {k: ApprovalRecord(**{**v, "received_at": datetime.fromisoformat(v["received_at"])})
                       for k, v in data["approvals"].items()}
    for k, v in data["executions"].items():
        status = v["status"]
        if status not in NO_RESEND_STATUSES | {"prepared"}:
            raise ValueError("Invalid stored execution status")
        # A process may have crashed after committing pending. Never replay it.
        state.executions[k] = ExecutionRecord(
            action=Action.model_validate(v["action"]), option_fingerprint=v["option_fingerprint"],
            status="unknown" if status == "pending" else status,
            result=ActionResult.model_validate(v["result"]) if v["result"] is not None else None,
            error="Interrupted before completion; no automatic replay" if status == "pending" else v["error"],
            attempts=v["attempts"],
        )
    state.ai_status, state.ranker_status = data["ai_status"], data["ranker_status"]
    return state


class SQLiteIncidentStore(IncidentStore):
    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = Path(path).resolve()
        self._failed = False
        self._revisions: dict[str, int] = {}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with closing(self._connect()) as db, db:
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version not in (0, 1):
                    raise ValueError("Unsupported containment DB schema")
                db.execute("CREATE TABLE IF NOT EXISTS incidents ("
                           "incident_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, payload TEXT NOT NULL)")
                db.execute("PRAGMA user_version=1")
                for iid, revision, payload in db.execute("SELECT incident_id, revision, payload FROM incidents"):
                    state = decode(payload)
                    if state.incident_id != iid:
                        raise ValueError("Stored incident ID mismatch")
                    self._incidents[iid] = state
                    self._revisions[iid] = revision
        except Exception as exc:
            raise PersistenceError("Cannot open or restore containment database") from exc

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=5)
        try:
            db.execute("PRAGMA synchronous=FULL")
        except Exception:
            db.close()
            raise
        return db

    def ensure_healthy(self) -> None:
        if self._failed:
            raise PersistenceError("Containment storage failed; restart after investigating the database")

    def get(self, incident_id: str) -> IncidentState | None:
        self.ensure_healthy()
        return super().get(incident_id)

    def _get_or_create(self, incident_id: str) -> IncidentState:
        self.ensure_healthy()
        return super()._get_or_create(incident_id)

    def all(self) -> dict[str, IncidentState]:
        self.ensure_healthy()
        return super().all()

    def save(self, state: IncidentState) -> None:
        self.ensure_healthy()
        iid = state.incident_id
        revision = self._revisions.get(iid)
        try:
            payload = encode(state)
            with closing(self._connect()) as db, db:
                if revision is None:
                    db.execute("INSERT INTO incidents VALUES (?, 1, ?)", (iid, payload))
                else:
                    changed = db.execute("UPDATE incidents SET payload=?, revision=revision+1 "
                                         "WHERE incident_id=? AND revision=?", (payload, iid, revision))
                    if changed.rowcount != 1:
                        raise PersistenceError("Concurrent or stale containment database writer")
            self._revisions[iid] = 1 if revision is None else revision + 1
        except Exception as exc:
            self._failed = True
            raise PersistenceError("Containment state was not committed; no further execution allowed") from exc
