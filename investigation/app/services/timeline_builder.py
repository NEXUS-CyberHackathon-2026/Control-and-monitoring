from app.models.incident import Event
from app.models.investigation import TimelineEvent

from app.services.event_analyzer import (
    EventAnalysisResult
)


def describe_event(event: Event) -> str:

    event_type = event.event_type.upper()

    component = event.component_id or "unknown component"

    actor = event.actor or "unknown actor"

    details = event.details

    # Login
    if event_type == "LOGIN":

        failures = details.get("after_failures")

        if failures is not None:

            return (
                f"Login on {component} by {actor} "
                f"after {failures} failed attempts"
            )

        return f"Login on {component} by {actor}"

    # Failed login
    if event_type == "LOGIN_FAILED":

        return (
            f"Failed login attempt on {component} "
            f"by {actor}"
        )

    # Network activity
    if event_type == "NETWORK":

        destination = details.get("dst", "unknown")

        if details.get("new_connection") is True:

            return (
                f"New network connection from "
                f"{component} to {destination}"
            )

        return (
            f"Network activity on {component}, "
            f"destination: {destination}"
        )

    # Configuration change
    if event_type == "CONFIG_CHANGE":

        parameter = details.get("param", "unknown")

        old_value = details.get("old", "unknown")

        new_value = details.get("new", "unknown")

        return (
            f"Configuration change on {component}: "
            f"{parameter} changed from {old_value} "
            f"to {new_value} by {actor}"
        )

    # Smart sign content change
    if event_type == "CONTENT_CHANGE":

        return (
            f"Content change reported on "
            f"{component} by {actor}"
        )

    # Emergency priority request
    if event_type == "PRIORITY_REQUEST":

        result = details.get("result", "unknown")

        intersection = details.get(
            "intersection",
            component
        )

        return (
            f"Emergency priority request at "
            f"{intersection}, result: {result}"
        )

    # Traffic alert
    if event_type == "TRAFFIC_ALERT":

        return (
            f"Traffic alert reported by "
            f"{event.source} for {component}"
        )

    # Police report
    if event_type == "POLICE_REPORT":

        return (
            f"Police report received "
            f"for {component}"
        )

    # Component or service status
    if event_type in {
        "STATUS",
        "HEALTH",
        "SERVICE_STATUS"
    }:

        status = details.get("status", "unknown")

        return (
            f"Status report for {component}: "
            f"{status}"
        )

    # Generic description
    return (
        f"{event.event_type} event reported "
        f"by {event.source} for {component}"
    )


def build_timeline(
    analysis: EventAnalysisResult
) -> list[TimelineEvent]:

    timeline = []

    ordered_events = sorted(

        analysis.ordered_events,

        key=lambda event: (
            event.time.timestamp(),
            event.event_id
        )
    )

    for event in ordered_events:

        timeline.append(

            TimelineEvent(

                time=event.time,

                event_id=event.event_id,

                what=describe_event(event)
            )
        )

    return timeline