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
    DetectionRecord,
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
from app.services.incident_grouping import DetectionContext, categories_from_analysis, external_ips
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
        state.configure_retention(settings.analysis_retention_alerts, settings.analysis_retention_normal,
                                  settings.detection_history_limit)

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

            seq = self.state.event_seq(event.event_id)
            await self._publish("event", None, event.model_dump(mode="json"), event.time, seq=seq)
            if event.component_id:
                await self._publish_component_status(event.component_id)

            window_start = event.time - timedelta(minutes=self.settings.detection_window_minutes)
            window_events = self.state.recent_events(window_start, event.time)

        detection_request = DetectionRequest(
            window_start=window_start,
            window_end=event.time,
            events=window_events,
        )
        detection_payload, analysis = await self._run_detection(detection_request)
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
        # B1/B3: שומרים את הזיהוי עם האירוע שהפעיל אותו ואת הניתוח המלא
        self.state.save_detection(
            DetectionRecord(seq=seq, trigger_event_id=event.event_id, window_start=window_start,
                            window_end=event.time, detection=detection,
                            received_at=datetime.now(timezone.utc)),
            analysis,
        )
        detection_message = {
            **detection.model_dump(mode="json"),
            "trigger_event_id": event.event_id,
            "window_start": window_start.isoformat(),
            "window_end": event.time.isoformat(),
            "analysis_available": analysis is not None,
        }
        await self._publish("detection", None, detection_message, event.time, seq=seq)

        if detection.verdict == DetectionVerdict.NORMAL:
            return

        evidence_events = [
            item for item in window_events if item.event_id in set(detection.evidence)
        ]
        # B2: צירוף לאירוע פתוח מתאים או פתיחת אירוע חדש (אטומי, במצב)
        context = DetectionContext(
            detection_id=detection.detection_id,
            verdict=detection.verdict.value,
            window_start=window_start,
            window_end=event.time,
            components=set(detection.components),
            evidence=set(detection.evidence),
            categories=categories_from_analysis(detection.verdict.value, analysis),
            external_ips=external_ips(evidence_events),
        )
        incident, created, merge_entry = self.state.attach_or_create_incident(
            detection,
            evidence_events,
            context,
            event.event_id,
            timedelta(minutes=self.settings.incident_merge_window_minutes),
            self.settings.incident_merge_min_evidence_overlap,
            IncidentPhase.DETECTED,
        )
        self.state.link_detection(detection.detection_id, incident.incident_id)
        self.state.pin_incident_analyses(incident)
        if not created:
            # זיהוי חוזר של אותו אירוע: רק עדכון קטן, בלי חקירה/בלימה מחדש
            await self._publish(
                "incident_update",
                incident.incident_id,
                {
                    "incident_id": incident.incident_id,
                    "status": incident.status.value,
                    "detection_count": incident.detection_count,
                    "last_event_time": incident.last_event_time.isoformat() if incident.last_event_time else None,
                    "updated_at": incident.updated_at.isoformat() if incident.updated_at else None,
                    "components": incident.components,
                    "categories": incident.categories,
                    "external_ips": incident.external_ips,
                    "event_count": len(incident.events),
                    "detections_after_resolution": incident.detections_after_resolution,
                    "merge": merge_entry.model_dump(mode="json"),
                },
                event.time,
                seq=seq,
            )
            return
        await self._publish_incident(incident)

        if detection.verdict == DetectionVerdict.ATTACK:
            investigating_incident = self.state.update_incident(
                incident.incident_id,
                status=IncidentPhase.INVESTIGATING,
            )
            await self._publish_incident(investigating_incident)
            await self._investigate_and_contain(investigating_incident)
        else:
            recovering_incident = self.state.update_incident(
                incident.incident_id,
                status=IncidentPhase.RECOVERING,
            )
            await self._publish_incident(recovering_incident)
            await self._recover(recovering_incident)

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

        contain_input = investigation
        if not investigation.entry_point:
            # הבלימה דורשת entry_point. המחקר לא קבע – נותנים את הרכיב הראשון שנפגע (מתועד באירוע)
            fallback = next(iter(investigation.affected_components or incident.detection.components), None)
            if fallback:
                contain_input = investigation.model_copy(update={"entry_point": fallback})
                containing_incident = self.state.update_incident(
                    incident.incident_id, containment_entry_point_fallback=fallback)
        options_payload = await self.clients.contain.recommend(contain_input)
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
            if current_incident.investigation:
                investigation_payload = current_incident.investigation.model_dump(mode="json")
            else:
                # תקלה: לא עברה חקירה. שירות ההתאוששות דורש מחקר מלא – בונים מינימלי מהזיהוי
                investigation_payload = self._fault_investigation(current_incident)
                if current_incident.recovery_context is None:
                    current_incident = self.state.update_incident(
                        current_incident.incident_id, recovery_context=investigation_payload)
            recovery_request = RecoveryRequest(
                incident_id=current_incident.incident_id,
                investigation=investigation_payload,
                applied_actions=self.state.list_applied_actions(current_incident.incident_id),
                component_status=self.state.component_statuses(),
            )
            response = await self.clients.recover.assess(recovery_request)
            result = self._validate_response(RecoveryResult, response, "recover")
            if result.incident_id != current_incident.incident_id:
                raise ServiceIntegrationError("Recovery returned a different incident_id")
            self.state.save_recovery(result)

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
        """מחקר מינימלי לתקלה – רק ממה שידוע בבקרה (זיהוי, ראיות, assets). בלי לנחש."""
        components = [c for c in (incident.components or incident.detection.components)
                      if self.state.has_component(c)]
        services = sorted({service for asset in self.state.assets if asset.component_id in components
                           for service in asset.services})
        analysis = self.state.get_analysis(incident.detection.detection_id) or {}
        severity = analysis.get("severity") if analysis.get("severity") in (
            "low", "medium", "high", "critical") else "medium"
        timeline = [{"time": e.time.isoformat(), "event_id": e.event_id,
                     "what": f"{e.event_type} {e.component_id or e.source}"} for e in incident.events[:20]]
        return {"incident_id": incident.incident_id, "attack_type": "technical_fault",
                "entry_point": components[0] if components else None,
                "affected_components": components, "affected_services": services, "severity": severity,
                "timeline": timeline, "summary": incident.detection.reason[:500]}

    async def _run_detection(self, request: DetectionRequest) -> tuple[dict, dict | None]:
        """B1: /detect/full אם הלקוח תומך (חוזה + ניתוח מלא מאותה הרצה), אחרת /detect."""
        payload = request.model_dump(mode="json")
        detect_full = getattr(self.clients.detect, "detect_full", None)
        if detect_full is None:
            return await self.clients.detect.detect(payload), None
        result = await detect_full(payload)
        analysis = result.get("analysis")
        return result["detection"], analysis if isinstance(analysis, dict) else None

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
        seq: int | None = None,
    ) -> None:
        message = UIMessage(
            type=message_type,
            incident_id=incident_id,
            time=message_time or datetime.now(timezone.utc),
            data=data,
            seq=seq,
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
