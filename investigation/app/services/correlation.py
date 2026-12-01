import networkx as nx

from pydantic import BaseModel

from app.config import (
    CORRELATION_WINDOW_SECONDS,
    CORRELATION_MIN_SCORE
)

from app.models.incident import Event

from app.services.event_analyzer import (
    EventAnalysisResult
)

from app.utils.assets_loader import load_assets


class EventCorrelation(BaseModel):

    source_event_id: str
    target_event_id: str

    score: int
    time_difference_seconds: float

    reasons: list[str]


class CorrelationResult(BaseModel):

    correlations: list[EventCorrelation]

    event_chains: list[list[str]]

    related_components: list[str]

    limitations: list[str]


def correlate_pair(
    first: Event,
    second: Event
) -> EventCorrelation | None:

    assets = load_assets()

    time_difference = (
        second.time.timestamp()
        - first.time.timestamp()
    )

    if (
        time_difference < 0
        or time_difference > CORRELATION_WINDOW_SECONDS
    ):
        return None

    score = 1
    reasons = ["Temporal proximity"]

    # Same component
    if (
            first.component_id is not None
            and first.component_id == second.component_id
    ):
        score += 2
        reasons.append("Same component")

    # Same actor
    if first.actor and first.actor == second.actor:

        score += 2
        reasons.append("Same actor")

    # Actor and component relationship
    if (
            first.component_id is not None
            and first.component_id == second.actor
    ) or (
            second.component_id is not None
            and second.component_id == first.actor
    ):

        score += 3
        reasons.append("Actor-component relationship")

    # Explicit network connection
    if (
        first.event_type.upper() == "NETWORK"
        and first.details.get("dst")
        == second.component_id
    ):

        score += 3
        reasons.append("Explicit network connection")

    # Dependency relationship
    first_asset = assets.get(first.component_id)
    second_asset = assets.get(second.component_id)

    if first_asset and second_asset:

        if (
            first.component_id
            in second_asset.depends_on

            or second.component_id
            in first_asset.depends_on
        ):

            score += 1
            reasons.append("Component dependency")

    if score < CORRELATION_MIN_SCORE:
        return None

    return EventCorrelation(
        source_event_id=first.event_id,
        target_event_id=second.event_id,
        score=score,
        time_difference_seconds=time_difference,
        reasons=reasons
    )


def correlate_events(
    analysis: EventAnalysisResult
) -> CorrelationResult:

    events = analysis.suspicious_events

    graph = nx.DiGraph()

    correlations = []
    limitations = []

    events_by_id = {
        event.event_id: event
        for event in events
    }

    # Add suspicious events as graph nodes
    for event in events:
        graph.add_node(event.event_id)

    # Compare suspicious events
    for i, first in enumerate(events):

        for j in range(i + 1, len(events)):

            second = events[j]

            time_difference = (
                second.time.timestamp()
                - first.time.timestamp()
            )

            if (
                time_difference
                > CORRELATION_WINDOW_SECONDS
            ):
                break

            correlation = correlate_pair(
                first,
                second
            )

            if correlation is None:
                continue

            correlations.append(correlation)

            graph.add_edge(
                first.event_id,
                second.event_id,
                weight=correlation.score
            )

    event_chains = []
    related_components = set()

    # Identify groups of connected events
    for group in nx.weakly_connected_components(graph):

        if len(group) < 2:
            continue

        chain = sorted(
            group,
            key=lambda event_id: (
                events_by_id[event_id].time.timestamp(),
                event_id
            )
        )

        event_chains.append(chain)

        for event_id in chain:

            related_components.add(
                events_by_id[event_id].component_id
            )

    if not correlations:
        limitations.append(
            "No correlated suspicious events found"
        )

    return CorrelationResult(
        correlations=correlations,
        event_chains=event_chains,
        related_components=sorted(related_components),
        limitations=limitations
    )