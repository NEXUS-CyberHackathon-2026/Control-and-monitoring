import json
from datetime import datetime, timezone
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
    Investigation,
    IncidentPhase,
    ManagedIncident,
    ParsedEvent,
)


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
            return True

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
            incident = ManagedIncident(
                incident_id=incident_id,
                status=status,
                created_at=datetime.now(timezone.utc),
                detection=detection,
                events=evidence_events,
            )
            self._incidents[incident_id] = incident
            self._applied_actions[incident_id] = []
            return incident

    def merge_into_open_incident(
        self,
        detection: Detection,
        evidence_events: list[ParsedEvent],
    ) -> tuple[ManagedIncident, bool] | None:
        """תקרית פתוחה עם אותו verdict ורכיב משותף -> מעדכנים אותה במקום לפתוח חדשה.
        תקרית שנסגרה: אם הזיהוי עדיין כולל ראיות שלה - מתעלמים; אם כל הראיות חדשות - תקרית חדשה.
        מחזיר (התקרית, האם נוספו ראיות חדשות), או None אם צריך לפתוח תקרית חדשה."""
        with self._lock:
            for incident in self._incidents.values():
                same_components = set(incident.detection.components) & set(detection.components) or (
                    not incident.detection.components and not detection.components
                )
                if incident.detection.verdict != detection.verdict or not same_components:
                    continue
                known = {event.event_id for event in incident.events}
                added = [event for event in evidence_events if event.event_id not in known]
                if incident.status == IncidentPhase.RESOLVED:
                    if len(added) < len(evidence_events):
                        # הזיהוי עדיין נשען על ראיות של תקרית שנסגרה (הן עדיין בחלון הזמן) - מתעלמים
                        return incident, False
                    continue  # כל הראיות חדשות = תקיפה חדשה
                updated = incident.model_copy(
                    update={"detection": detection, "events": incident.events + added}
                )
                self._incidents[incident.incident_id] = updated
                return updated, bool(added)
            return None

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
    ) -> ManagedIncident:
        with self._lock:
            current = self._incidents[incident_id]
            changes = {}
            if status is not None:
                changes["status"] = status
            if investigation is not None:
                changes["investigation"] = investigation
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
