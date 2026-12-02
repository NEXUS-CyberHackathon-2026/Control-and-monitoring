import asyncio
from datetime import datetime, timedelta, timezone
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from app.clients.base_client import ServiceIntegrationError
from app.clients.factory import ServiceClients
from app.config import Settings
from app.models.contracts import (
    ActionApproval,
    AppliedAction,
    ContainmentOptions,
    Detection,
    DetectionRequest,
    DetectionVerdict,
    GeneratorAction,
    IncidentPhase,
    Investigation,
    ManagedIncident,
    ParsedEvent,
    RawRecord,
    RecoveryRequest,
    RecoveryResult,
    UIMessage,
)
from app.state.orchestration_state import OrchestrationState
from app.ws.connection_manager import ConnectionManager

ResponseModel = TypeVar("ResponseModel", bound=BaseModel)


class OrchestrationService:
    def __init__(
        self,
        state: OrchestrationState,
        clients: ServiceClients,
        connections: ConnectionManager,
        settings: Settings,
    ) -> None:
        self.state = state
        self.clients = clients
        self.connections = connections
        self.settings = settings
        self._ingest_lock = asyncio.Lock()

    async def ingest(self, raw_record: RawRecord) -> None:
        async with self._ingest_lock:
            raw_payload = raw_record.model_dump(mode="json")
            parsed_payload = await self.clients.parser.parse(raw_payload)
            event = self._validate_response(ParsedEvent, parsed_payload, "parser")
            if event.source != raw_record.source:
                raise ServiceIntegrationError("Parser changed the event source")
            if event.component_id and not self.state.has_component(event.component_id):
                raise ServiceIntegrationError(
                    f"Parser returned unknown component_id: {event.component_id}"
                )
            try:
                is_new_event = self.state.save_event(event)
            except ValueError as exc:
                raise ServiceIntegrationError(str(exc)) from exc
            if not is_new_event:
                return

            await self._publish("event", None, event.model_dump(mode="json"), event.time)
            if event.component_id:
                await self._publish_component_status(event.component_id)

            window_start = event.time - timedelta(minutes=self.settings.detection_window_minutes)
            window_events = self.state.recent_events(window_start, event.time)

        detection_request = DetectionRequest(
            window_start=window_start,
            window_end=event.time,
            events=window_events,
        )
        detection_payload = await self.clients.detect.detect(
            detection_request.model_dump(mode="json")
        )
        detection = self._validate_response(Detection, detection_payload, "detect")
        event_ids = {window_event.event_id for window_event in window_events}
        if not set(detection.evidence).issubset(event_ids):
            raise ServiceIntegrationError("Detection returned evidence outside the submitted window")
        unknown_components = set(detection.components) - {
            asset.component_id for asset in self.state.assets
        }
        if unknown_components:
            raise ServiceIntegrationError(
                f"Detection returned unknown components: {', '.join(sorted(unknown_components))}"
            )
        await self._publish("detection", None, detection.model_dump(mode="json"), event.time)

        if detection.verdict == DetectionVerdict.NORMAL:
            return

        evidence_events = [
            item for item in window_events if item.event_id in set(detection.evidence)
        ]
        merged = self.state.merge_into_open_incident(detection, evidence_events)
        if merged is not None:
            # כבר יש תקרית פתוחה על אותם רכיבים: מוסיפים ראיות ולא פותחים תקרית חדשה
            incident, has_new_evidence = merged
            if has_new_evidence:
                await self._publish_incident(incident)
            if incident.status == IncidentPhase.DETECTED and self._ready_to_investigate(incident):
                await self._start_investigation(incident)
            return

        incident = self.state.create_incident(
            detection,
            evidence_events,
            IncidentPhase.DETECTED,
        )
        await self._publish_incident(incident)

        if detection.verdict == DetectionVerdict.ATTACK:
            # מחקר רק כשהראיות מלאות; אחרת התקרית מחכה ב-detected ומתעדכנת באירועים הבאים
            if self._ready_to_investigate(incident):
                await self._start_investigation(incident)
        else:
            recovering_incident = self.state.update_incident(
                incident.incident_id,
                status=IncidentPhase.RECOVERING,
            )
            await self._publish_incident(recovering_incident)
            await self._recover(recovering_incident)

    def _ready_to_investigate(self, incident: ManagedIncident) -> bool:
        """התוקף כבר שינה רכיבים ועברו כמה שניות מהשינוי האחרון, או שחיכינו מספיק זמן."""
        now = datetime.now(timezone.utc)
        changes = [
            event.time for event in incident.events
            if event.event_type in ("CONFIG_CHANGE", "CONTENT_CHANGE")
        ]
        settled = changes and now - max(changes) >= timedelta(seconds=self.settings.investigate_settle_seconds)
        waited = now - incident.created_at
        return bool(settled) or waited >= timedelta(seconds=self.settings.investigate_max_wait_seconds)

    async def _start_investigation(self, incident: ManagedIncident) -> None:
        # הסטטוס משתנה לפני ה-await, כדי ששני אירועים במקביל לא ישלחו את אותה תקרית פעמיים
        investigating_incident = self.state.update_incident(
            incident.incident_id,
            status=IncidentPhase.INVESTIGATING,
        )
        await self._publish_incident(investigating_incident)
        await self._investigate_and_contain(investigating_incident)

    async def approve_action(self, approval: ActionApproval) -> AppliedAction:
        incident = self.state.get_incident(approval.incident_id)
        if incident is None:
            raise KeyError(approval.incident_id)
        if incident.status != IncidentPhase.CONTAINING:
            raise ValueError("Incident is not waiting for a containment action")

        options = self.state.get_options(incident.incident_id)
        if options is None:
            raise ValueError("Containment options are not available")
        selected_option = next(
            (option for option in options.options if option.option_id == approval.option_id),
            None,
        )
        if selected_option is None:
            raise KeyError(approval.option_id)
        if not self.state.has_component(selected_option.target):
            raise ServiceIntegrationError(
                f"Containment option targets unknown component: {selected_option.target}"
            )

        action_id = self.state.reserve_action_id(incident.incident_id, selected_option.option_id)
        if action_id is None:
            raise ValueError("This containment option has already been submitted for execution")
        action_request = GeneratorAction(
            action_id=action_id,
            incident_id=incident.incident_id,
            option_id=selected_option.option_id,
            action=selected_option.action,
            target=selected_option.target,
            mode="approval",
        )
        action_payload = await self.clients.generator.apply_action(action_request)
        action_data = {**action_request.model_dump(mode="json"), **action_payload}
        action_data["approved_by"] = approval.approved_by
        action = self._validate_response(AppliedAction, action_data, "generator")
        if (
            action.action_id != action_id
            or action.incident_id != incident.incident_id
            or action.option_id != selected_option.option_id
            or action.action != selected_option.action
            or action.target != selected_option.target
            or action.mode != "approval"
        ):
            raise ServiceIntegrationError("Generator response does not match the approved action")
        self.state.save_applied_action(action)

        if action.applied and action.new_status:
            self.state.update_component_status(action.target, action.new_status)
            await self._publish_component_status(action.target, incident.incident_id)

        await self._publish(
            "action",
            incident.incident_id,
            action.model_dump(mode="json"),
        )
        if action.applied:
            recovering_incident = self.state.update_incident(
                incident.incident_id,
                status=IncidentPhase.RECOVERING,
            )
            await self._publish_incident(recovering_incident)
            await self._recover(recovering_incident)
        return action

    async def retry_recovery(self, incident_id: str) -> RecoveryResult:
        incident = self.state.get_incident(incident_id)
        if incident is None:
            raise KeyError(incident_id)
        if incident.status != IncidentPhase.RECOVERING:
            raise ValueError("Incident is not recovering")
        return await self._recover(incident)

    async def _investigate_and_contain(self, incident: ManagedIncident) -> None:
        investigation_payload = {
            "incident_id": incident.incident_id,
            "status": IncidentPhase.INVESTIGATING.value,
            "created_at": incident.created_at.isoformat(),
            "detection": incident.detection.model_dump(mode="json"),
            "events": [event.model_dump(mode="json") for event in incident.events],
        }
        result = await self.clients.investigate.investigate(investigation_payload)
        investigation = self._validate_response(Investigation, result, "investigate")
        if investigation.incident_id != incident.incident_id:
            raise ServiceIntegrationError("Investigation returned a different incident_id")
        updated_incident = self.state.update_incident(
            incident.incident_id,
            investigation=investigation,
        )
        await self._publish(
            "investigation",
            incident.incident_id,
            investigation.model_dump(mode="json"),
        )
        containing_incident = self.state.update_incident(
            incident.incident_id,
            status=IncidentPhase.CONTAINING,
        )
        await self._publish_incident(containing_incident)

        options_payload = await self.clients.contain.recommend(investigation)
        options = self._validate_response(
            ContainmentOptions,
            options_payload,
            "contain",
        )
        if options.incident_id != updated_incident.incident_id:
            raise ServiceIntegrationError("Containment returned a different incident_id")
        for option in options.options:
            if not self.state.has_component(option.target):
                raise ServiceIntegrationError(
                    f"Containment returned unknown target: {option.target}"
                )
        self.state.save_options(options)
        await self._publish(
            "options",
            incident.incident_id,
            options.model_dump(mode="json"),
        )

    async def _recover(self, incident: ManagedIncident) -> RecoveryResult:
        result = None
        for _ in range(self.settings.recovery_attempt_limit):
            current_incident = self.state.get_incident(incident.incident_id)
            if current_incident is None:
                raise KeyError(incident.incident_id)
            recovery_request = RecoveryRequest(
                incident_id=current_incident.incident_id,
                investigation=(
                    current_incident.investigation.model_dump(mode="json")
                    if current_incident.investigation
                    else self._fault_investigation(current_incident)
                ),
                applied_actions=self.state.list_applied_actions(current_incident.incident_id),
                component_status=self.state.component_statuses(),
            )
            response = await self.clients.recover.assess(recovery_request)
            result = self._validate_response(RecoveryResult, response, "recover")
            if result.incident_id != current_incident.incident_id:
                raise ServiceIntegrationError("Recovery returned a different incident_id")

            for service_status in result.services:
                try:
                    updated_components = self.state.update_service_status(
                        service_status.service,
                        service_status.status,
                    )
                except ValueError as exc:
                    raise ServiceIntegrationError(str(exc)) from exc
                for component_status in updated_components:
                    await self._publish(
                        "component_status",
                        current_incident.incident_id,
                        component_status.model_dump(mode="json"),
                    )

            await self._publish(
                "recovery",
                current_incident.incident_id,
                result.model_dump(mode="json"),
            )
            if result.overall == "resolved":
                resolved_incident = self.state.update_incident(
                    current_incident.incident_id,
                    status=IncidentPhase.RESOLVED,
                )
                await self._publish_incident(resolved_incident)
                return result
        if result is None:
            raise RuntimeError("Recovery service was not called")
        return result

    def _fault_investigation(self, incident: ManagedIncident) -> dict:
        """תקלה לא עוברת מחקר. בונים מהזיהוי את המינימום שההתאוששות צריכה."""
        components = incident.detection.components
        services = sorted({
            service
            for asset in self.state.assets
            if asset.component_id in components
            for service in asset.services
        })
        return {
            "incident_id": incident.incident_id,
            "attack_type": "fault",
            "entry_point": components[0] if components else "unknown",
            "affected_components": components,
            "affected_services": services,
            "severity": "low",
            "timeline": [
                {"time": event.time.isoformat(), "event_id": event.event_id, "what": event.event_type}
                for event in incident.events
            ],
            "summary": incident.detection.reason,
        }

    async def _publish_incident(self, incident: ManagedIncident) -> None:
        await self._publish(
            "incident",
            incident.incident_id,
            incident.model_dump(mode="json"),
        )

    async def _publish_component_status(
        self,
        component_id: str,
        incident_id: str | None = None,
    ) -> None:
        status = next(
            item
            for item in self.state.component_statuses()
            if item.component_id == component_id
        )
        await self._publish(
            "component_status",
            incident_id,
            status.model_dump(mode="json"),
        )

    async def _publish(
        self,
        message_type: str,
        incident_id: str | None,
        data: dict,
        message_time: datetime | None = None,
    ) -> None:
        message = UIMessage(
            type=message_type,
            incident_id=incident_id,
            time=message_time or datetime.now(timezone.utc),
            data=data,
        )
        await self.connections.broadcast(message.model_dump(mode="json"))

    @staticmethod
    def _validate_response(
        model: type[ResponseModel],
        payload: dict,
        service_name: str,
    ) -> ResponseModel:
        try:
            return model.model_validate(payload)
        except ValidationError as exc:
            raise ServiceIntegrationError(
                f"{service_name} returned an invalid response: {exc}"
            ) from exc
