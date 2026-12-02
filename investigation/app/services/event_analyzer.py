from collections import defaultdict

from pydantic import BaseModel

from app.models.incident import Event, InvestigationRequest
from app.utils.assets_loader import load_assets


class EventAnalysisResult(BaseModel):

    ordered_events: list[Event]

    suspicious_events: list[Event]

    detection_evidence: list[Event]

    events_by_component: dict[str, list[Event]]

    events_by_source: dict[str, list[Event]]

    unknown_components: list[str]

    limitations: list[str]


def is_suspicious(event: Event) -> bool:

    event_type = event.event_type.upper()
    details = event.details

    # Suspicious login
    if event_type == "LOGIN":

        failures = details.get("after_failures", 0)

        if isinstance(failures, (int, float)):
            if failures >= 5:
                return True

    # New network connection
    if event_type == "NETWORK":

        if details.get("new_connection") is True:
            return True

    # Configuration changes (CONTENT_CHANGE = content of a smart sign, also a configuration change)
    if event_type in ("CONFIG_CHANGE", "CONTENT_CHANGE"):
        return True

    return False


def analyze_events(
    request: InvestigationRequest
) -> EventAnalysisResult:

    assets = load_assets()

    limitations = []

    unique_events = {}

    # Remove duplicate events
    for event in request.events:

        if event.event_id in unique_events:

            if unique_events[event.event_id] != event:
                limitations.append(
                    f"Conflicting event: {event.event_id}"
                )

            continue

        unique_events[event.event_id] = event

    # Sort events chronologically
    ordered_events = sorted(
        unique_events.values(),
        key=lambda event: event.time.timestamp()
    )

    suspicious_events = []
    detection_evidence = []

    events_by_component = defaultdict(list)
    events_by_source = defaultdict(list)

    unknown_components = set()

    evidence_ids = set(request.detection.evidence)

    # Analyze every event
    for event in ordered_events:

        # Group events by source
        events_by_source[event.source].append(event)

        # Handle mapped and unmapped components
        if event.component_id is not None:

            events_by_component[event.component_id].append(
                event
            )

            if event.component_id not in assets:
                unknown_components.add(event.component_id)

        else:

            limitations.append(
                f"Unmapped component in event: {event.event_id}"
            )

        # Identify detection evidence
        if event.event_id in evidence_ids:
            detection_evidence.append(event)

        # Identify suspicious events
        if (
            is_suspicious(event)
            or event.event_id in evidence_ids
        ):
            suspicious_events.append(event)

    # Identify missing evidence
    missing_evidence = (
        evidence_ids - set(unique_events)
    )

    for event_id in sorted(missing_evidence):

        limitations.append(
            f"Missing detection evidence: {event_id}"
        )

    # Identify unknown components
    for component_id in sorted(unknown_components):

        limitations.append(
            f"Unknown component: {component_id}"
        )

    # Handle empty event list
    if not ordered_events:

        limitations.append("No events provided")

    return EventAnalysisResult(

        ordered_events=ordered_events,

        suspicious_events=suspicious_events,

        detection_evidence=detection_evidence,

        events_by_component=dict(events_by_component),

        events_by_source=dict(events_by_source),

        unknown_components=sorted(unknown_components),

        limitations=limitations
    )