import json
from collections import Counter, OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock
from uuid import uuid4

from pydantic import TypeAdapter

from app.models.contracts import (
    AppliedAction,
    ComponentAsset,
    ComponentStatus,
    ContainmentOptions,
    Detection,
    DetectionRecord,
    IncidentMergeEntry,
    Investigation,
    IncidentPhase,
    ManagedIncident,
    ParsedEvent,
    RecoveryResult,
)
from app.services.incident_grouping import DetectionContext, IncidentContext, best_match

MERGE_LOG_IN_INCIDENT = 50   # רק האחרונים בתוך ManagedIncident; המלא ב-GET /incidents/{id}/detections


class OrchestrationState:
    def __init__(self, assets_file: str | Path) -> None:
        asset_path = Path(assets_file)
        try:
            asset_data = json.loads(asset_path.read_text(encoding="utf-8"))
            self.assets = TypeAdapter(list[ComponentAsset]).validate_python(asset_data)
        except (OSError, ValueError) as exc:
            raise ValueError(f"Unable to load component assets from {asset_path}: {exc}") from exc

        component_ids = {asset.component_id for asset in self.assets}
        if len(component_ids) != len(self.assets):
            raise ValueError("assets.json contains duplicate component_id values")
        for asset in self.assets:
            missing_dependencies = set(asset.depends_on) - component_ids
            if missing_dependencies:
                raise ValueError(
                    f"{asset.component_id} references unknown dependencies: "
                    f"{', '.join(sorted(missing_dependencies))}"
                )

        self._events: dict[str, ParsedEvent] = {}
        self._incidents: dict[str, ManagedIncident] = {}
        self._options: dict[str, ContainmentOptions] = {}
        self._applied_actions: dict[str, list[AppliedAction]] = {}
        self._reserved_actions: dict[tuple[str, str], str] = {}
        self._component_status = {asset.component_id: "ok" for asset in self.assets}
        self._next_incident_number = 1
        self._lock = RLock()
        # B4: סדר קבלה של אירועים (seq) – לדפדוף ולהשלמה אחרי ניתוק
        self._event_order: list[str] = []
        self._event_seq: dict[str, int] = {}
        # B1/B3: זיהויים שנשמרו + ניתוחים מלאים (עם מגבלת זיכרון)
        self._detections: dict[str, DetectionRecord] = {}
        self._detection_order: list[str] = []
        self._detection_by_trigger: dict[str, str] = {}
        self._analysis_alerts: OrderedDict[str, dict] = OrderedDict()
        self._analysis_normal: OrderedDict[str, dict] = OrderedDict()
        self._analysis_limits = (1000, 300, 100_000)
        # ניתוחים "מוצמדים": הזיהוי שפתח כל אירוע והזיהוי האחרון שלו – לא נפלטים במגבלת השמירה,
        # כדי שכל אירוע יישאר עם ניתוח מלא גם כשאירוע אחר מייצר אלפי זיהויים
        self._analysis_pinned: dict[str, dict] = {}
        self._pins_by_incident: dict[str, set[str]] = {}
        # B2: יומן קיבוץ מלא לכל אירוע; B4: היסטוריית התאוששות
        self._merge_logs: dict[str, list[IncidentMergeEntry]] = {}
        self._recoveries: dict[str, list[RecoveryResult]] = {}

    def configure_retention(self, alerts: int, normal: int, detections: int) -> None:
        self._analysis_limits = (alerts, normal, detections)

    def has_component(self, component_id: str) -> bool:
        return component_id in self._component_status

    def has_service(self, service_name: str) -> bool:
        return any(service_name in asset.services for asset in self.assets)

    def save_event(self, event: ParsedEvent) -> bool:
        with self._lock:
            previous = self._events.get(event.event_id)
            if previous is not None:
                if previous != event:
                    raise ValueError(f"Conflicting event_id received: {event.event_id}")
                return False
            self._events[event.event_id] = event
            self._event_order.append(event.event_id)
            self._event_seq[event.event_id] = len(self._event_order)
            return True

    def event_seq(self, event_id: str) -> int | None:
        with self._lock:
            return self._event_seq.get(event_id)

    def get_event(self, event_id: str) -> ParsedEvent | None:
        with self._lock:
            return self._events.get(event_id)

    def latest_seq(self) -> int:
        with self._lock:
            return len(self._event_order)

    def events_page(self, after_seq: int = 0, since=None, until=None, limit: int = 500,
                    component_id=None, event_type=None, severity=None):
        """אירועים לפי סדר קבלה אחרי after_seq, עם סינון זמן (זמן האירוע). מחזיר (items, next_after_seq, has_more)."""
        with self._lock:
            items, position = [], max(after_seq, 0)
            while position < len(self._event_order) and len(items) < limit:
                event = self._events[self._event_order[position]]
                position += 1
                if since and event.time < since or until and event.time > until:
                    continue
                if component_id and event.component_id != component_id:
                    continue
                if event_type and event.event_type != event_type or severity and event.severity != severity:
                    continue
                items.append((position, event))
            return items, position, position < len(self._event_order)

    # ------------------------------------------------------------------ B1/B3 זיהויים
    def save_detection(self, record: DetectionRecord, analysis: dict | None) -> bool:
        with self._lock:
            self._detection_by_trigger.setdefault(record.trigger_event_id, record.detection.detection_id)
            if record.detection.detection_id in self._detections:
                return False
            alerts_limit, normal_limit, history_limit = self._analysis_limits
            record = record.model_copy(update={"analysis_available": analysis is not None})
            self._detections[record.detection.detection_id] = record
            self._detection_order.append(record.detection.detection_id)
            if len(self._detection_order) > history_limit:
                dropped = self._detection_order.pop(0)
                self._detections.pop(dropped, None)
            if analysis is not None:
                store, limit = ((self._analysis_normal, normal_limit) if record.detection.verdict == "normal"
                                else (self._analysis_alerts, alerts_limit))
                store[record.detection.detection_id] = analysis
                while len(store) > limit:
                    old_id, _ = store.popitem(last=False)
                    self._set_analysis_available(old_id)
            return True

    def link_detection(self, detection_id: str, incident_id: str) -> None:
        with self._lock:
            record = self._detections.get(detection_id)
            if record is not None and record.incident_id is None:
                self._detections[detection_id] = record.model_copy(update={"incident_id": incident_id})

    def get_detection(self, detection_id: str) -> DetectionRecord | None:
        with self._lock:
            return self._detections.get(detection_id)

    def detection_for_event(self, event_id: str) -> DetectionRecord | None:
        with self._lock:
            detection_id = self._detection_by_trigger.get(event_id)
            return self._detections.get(detection_id) if detection_id else None

    def get_analysis(self, detection_id: str) -> dict | None:
        with self._lock:
            return (self._analysis_pinned.get(detection_id) or self._analysis_alerts.get(detection_id)
                    or self._analysis_normal.get(detection_id))

    def pin_incident_analyses(self, incident: ManagedIncident) -> None:
        """מצמיד את הניתוח של הזיהוי הפותח ושל האחרון; משחרר את ה"אחרון" הקודם של אותו אירוע."""
        with self._lock:
            wanted = {incident.detection.detection_id}
            if incident.latest_detection is not None:
                wanted.add(incident.latest_detection.detection_id)
            previous = self._pins_by_incident.get(incident.incident_id, set())
            for detection_id in previous - wanted:
                if not any(detection_id in pins for other, pins in self._pins_by_incident.items()
                           if other != incident.incident_id):
                    analysis = self._analysis_pinned.pop(detection_id, None)
                    if analysis is not None:          # חוזר לתור הרגיל (עדיין חדש), נפלט ממנו כרגיל
                        self._analysis_alerts[detection_id] = analysis
                        while len(self._analysis_alerts) > self._analysis_limits[0]:
                            old_id, _ = self._analysis_alerts.popitem(last=False)
                            self._set_analysis_available(old_id)
                    self._set_analysis_available(detection_id)
            for detection_id in wanted - previous:
                analysis = self._analysis_alerts.pop(detection_id, None) or self._analysis_pinned.get(detection_id)
                if analysis is not None:
                    self._analysis_pinned[detection_id] = analysis
            self._pins_by_incident[incident.incident_id] = wanted

    def _set_analysis_available(self, detection_id: str) -> None:
        record = self._detections.get(detection_id)
        if record is not None:
            available = detection_id in self._analysis_pinned or detection_id in self._analysis_alerts                 or detection_id in self._analysis_normal
            self._detections[detection_id] = record.model_copy(update={"analysis_available": available})

    def detections_page(self, after_seq: int = 0, since=None, until=None, verdict=None, limit: int = 500):
        with self._lock:
            records = [self._detections[d] for d in self._detection_order]
        records = [r for r in records if r.seq > after_seq and (not since or r.window_end >= since)
                   and (not until or r.window_end <= until) and (not verdict or r.detection.verdict == verdict)]
        records.sort(key=lambda r: r.seq)
        return records[:limit], len(records) > limit

    # ------------------------------------------------------------------ B2 קיבוץ
    def attach_or_create_incident(self, detection: Detection, evidence_events: list[ParsedEvent],
                                  context: DetectionContext, trigger_event_id: str | None,
                                  merge_window: timedelta, min_overlap: float, status: IncidentPhase):
        """אטומי: מצרף את הזיהוי לאירוע פתוח מתאים, או פותח אירוע חדש.
        מחזיר (incident, created, merge_entry)."""
        with self._lock:
            candidates = [
                IncidentContext(i.incident_id, i.detection.verdict.value, i.status != IncidentPhase.RESOLVED,
                                i.last_event_time or i.created_at, set(i.components or i.detection.components),
                                {e.event_id for e in i.events}, set(i.categories), set(i.external_ips))
                for i in self._incidents.values()
            ]
            match = best_match(candidates, context, merge_window, min_overlap)
            now = datetime.now(timezone.utc)
            if match is None:
                incident = self.create_incident(detection, evidence_events, status)
                entry = IncidentMergeEntry(
                    detection_id=detection.detection_id, trigger_event_id=trigger_event_id,
                    window_end=context.window_end, verdict=detection.verdict, confidence=detection.confidence,
                    components=detection.components, evidence=detection.evidence,
                    added_event_ids=[e.event_id for e in evidence_events], categories=sorted(context.categories),
                    rationale="opened a new incident (no open incident matched)")
                times = [e.time for e in evidence_events] or [context.window_end]
                incident = incident.model_copy(update={
                    "updated_at": now, "first_event_time": min(times), "last_event_time": context.window_end,
                    "latest_detection": detection, "detection_ids": [detection.detection_id],
                    "components": sorted(context.components), "categories": sorted(context.categories),
                    "external_ips": sorted(context.external_ips), "merge_log": [entry]})
                self._incidents[incident.incident_id] = incident
                self._merge_logs[incident.incident_id] = [entry]
                return incident, True, entry

            current = self._incidents[match.incident_id]
            known = {e.event_id for e in current.events}
            added = [e for e in evidence_events if e.event_id not in known]
            entry = IncidentMergeEntry(
                detection_id=detection.detection_id, trigger_event_id=trigger_event_id,
                window_end=context.window_end, verdict=detection.verdict, confidence=detection.confidence,
                components=detection.components, evidence=detection.evidence,
                added_event_ids=[e.event_id for e in added], categories=sorted(context.categories),
                score=match.score, rationale=match.rationale)
            log = self._merge_logs.setdefault(current.incident_id, [])
            log.append(entry)
            detection_ids = current.detection_ids + ([detection.detection_id]
                                                     if detection.detection_id not in current.detection_ids else [])
            times = [current.first_event_time or current.created_at] + [e.time for e in added]
            updated = current.model_copy(update={
                "events": sorted(current.events + added, key=lambda e: (e.time, e.event_id)),
                "updated_at": now, "first_event_time": min(times),
                "last_event_time": max(current.last_event_time or context.window_end, context.window_end),
                "latest_detection": detection, "detection_ids": detection_ids,
                "detection_count": current.detection_count + 1,
                "components": sorted(set(current.components) | context.components),
                "categories": sorted(set(current.categories) | context.categories),
                "external_ips": sorted(set(current.external_ips) | context.external_ips),
                "merge_log": log[-MERGE_LOG_IN_INCIDENT:],
                **({"detections_after_resolution": current.detections_after_resolution + 1,
                    "last_detection_after_resolution": context.window_end}
                   if current.status == IncidentPhase.RESOLVED else {})})
            self._incidents[current.incident_id] = updated
            return updated, False, entry

    def merge_log(self, incident_id: str) -> list[IncidentMergeEntry]:
        with self._lock:
            return list(self._merge_logs.get(incident_id, []))

    # ------------------------------------------------------------------ B4 התאוששות וסטטיסטיקה
    def save_recovery(self, result: RecoveryResult) -> None:
        with self._lock:
            self._recoveries.setdefault(result.incident_id, []).append(result)

    def list_recoveries(self, incident_id: str) -> list[RecoveryResult]:
        with self._lock:
            return list(self._recoveries.get(incident_id, []))

    def stats(self) -> dict:
        with self._lock:
            events = list(self._events.values())
            detections = [self._detections[d] for d in self._detection_order]
            incidents = list(self._incidents.values())
            return {
                "latest_seq": len(self._event_order),
                "events_total": len(events),
                "events_by_severity": dict(Counter(e.severity or "unknown" for e in events)),
                "events_by_component": dict(Counter(e.component_id or e.source for e in events)),
                "events_by_type": dict(Counter(e.event_type for e in events)),
                "events_by_category": dict(Counter(e.category or "unknown" for e in events)),
                "detections_total": len(detections),
                "detections_by_verdict": dict(Counter(r.detection.verdict.value for r in detections)),
                "incidents_total": len(incidents),
                "incidents_by_status": dict(Counter(i.status.value for i in incidents)),
                "incidents_by_verdict": dict(Counter(i.detection.verdict.value for i in incidents)),
                "first_event_time": min((e.time for e in events), default=None),
                "last_event_time": max((e.time for e in events), default=None),
            }

    def recent_events(self, start_time, end_time) -> list[ParsedEvent]:
        with self._lock:
            events = [
                event
                for event in self._events.values()
                if start_time <= event.time <= end_time
            ]
        return sorted(events, key=lambda event: event.time)

    def create_incident(
        self,
        detection: Detection,
        evidence_events: list[ParsedEvent],
        status: IncidentPhase,
    ) -> ManagedIncident:
        with self._lock:
            incident_id = f"inc-{self._next_incident_number:06d}"
            self._next_incident_number += 1
            now = datetime.now(timezone.utc)
            incident = ManagedIncident(
                incident_id=incident_id,
                status=status,
                created_at=now,
                detection=detection,
                events=evidence_events,
                updated_at=now,
                latest_detection=detection,
                detection_ids=[detection.detection_id],
                components=list(detection.components),
            )
            self._incidents[incident_id] = incident
            self._applied_actions[incident_id] = []
            return incident

    def get_incident(self, incident_id: str) -> ManagedIncident | None:
        with self._lock:
            return self._incidents.get(incident_id)

    def list_incidents(self) -> list[ManagedIncident]:
        with self._lock:
            return list(self._incidents.values())

    def update_incident(
        self,
        incident_id: str,
        *,
        status: IncidentPhase | None = None,
        investigation: Investigation | None = None,
        **extra,
    ) -> ManagedIncident:
        with self._lock:
            current = self._incidents[incident_id]
            changes = dict(extra)
            if status is not None:
                changes["status"] = status
            if investigation is not None:
                changes["investigation"] = investigation
            changes["updated_at"] = datetime.now(timezone.utc)
            updated = current.model_copy(update=changes)
            self._incidents[incident_id] = updated
            return updated

    def save_options(self, options: ContainmentOptions) -> None:
        with self._lock:
            self._options[options.incident_id] = options

    def get_options(self, incident_id: str) -> ContainmentOptions | None:
        with self._lock:
            return self._options.get(incident_id)

    def save_applied_action(self, action: AppliedAction) -> None:
        with self._lock:
            self._applied_actions[action.incident_id].append(action)

    def reserve_action_id(self, incident_id: str, option_id: str) -> str | None:
        with self._lock:
            reservation_key = (incident_id, option_id)
            if reservation_key in self._reserved_actions:
                return None
            action_id = f"act-{uuid4().hex}"
            self._reserved_actions[reservation_key] = action_id
            return action_id

    def list_applied_actions(self, incident_id: str) -> list[AppliedAction]:
        with self._lock:
            return list(self._applied_actions[incident_id])

    def component_statuses(self) -> list[ComponentStatus]:
        with self._lock:
            return [
                ComponentStatus(component_id=component_id, status=status)
                for component_id, status in self._component_status.items()
            ]

    def update_component_status(self, component_id: str, status: str) -> ComponentStatus:
        with self._lock:
            if component_id not in self._component_status:
                raise ValueError(f"Unknown component_id: {component_id}")
            self._component_status[component_id] = status
            return ComponentStatus(component_id=component_id, status=status)

    def update_service_status(self, service_name: str, status: str) -> list[ComponentStatus]:
        with self._lock:
            affected = [
                asset.component_id
                for asset in self.assets
                if service_name in asset.services
            ]
            if not affected:
                raise ValueError(f"Unknown service: {service_name}")
            for component_id in affected:
                self._component_status[component_id] = status
            return [
                ComponentStatus(component_id=component_id, status=status)
                for component_id in affected
            ]
