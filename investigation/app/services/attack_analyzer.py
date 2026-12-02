from pydantic import BaseModel

from app.services.event_analyzer import (
    EventAnalysisResult
)

from app.services.correlation import (
    CorrelationResult
)

from app.utils.assets_loader import load_assets


class AttackAnalysisResult(BaseModel):

    attack_type: str

    entry_point: str | None

    affected_components: list[str]

    suspected_components: list[str]

    evidence: list[str]

    reasons: list[str]

    limitations: list[str]


def analyze_attack(
    analysis: EventAnalysisResult,
    correlation: CorrelationResult
) -> AttackAnalysisResult:

    assets = load_assets()

    attack_type = "unknown"
    entry_point = None

    affected_components = set()
    suspected_components = set()
    evidence = set()

    reasons = []
    limitations = []

    suspicious_logins = []
    network_events = []
    config_changes = []

    # Classify suspicious events
    for event in analysis.suspicious_events:

        event_type = event.event_type.upper()

        if event.component_id not in assets:
            continue

        if event_type == "LOGIN":

            failures = event.details.get(
                "after_failures", 0
            )

            if (
                isinstance(failures, (int, float))
                and failures >= 5
            ):
                suspicious_logins.append(event)

        elif event_type == "NETWORK":

            if event.details.get("new_connection") is True:
                network_events.append(event)

        # CONTENT_CHANGE (e.g. fake text on vms-01) is handled like a configuration change
        elif event_type in ("CONFIG_CHANGE", "CONTENT_CHANGE"):

            details = event.details

            if (
                "old" in details
                and "new" in details
                and details["old"] != details["new"]
            ):
                config_changes.append(event)

    # Build a set of correlated event pairs
    correlated_pairs = {
        (
            item.source_event_id,
            item.target_event_id
        )
        for item in correlation.correlations
    }

    # Identify possible attack sequences
    matched_sequences = []

    for login in suspicious_logins:

        for network in network_events:

            if (
                login.component_id
                != network.component_id
            ):
                continue

            if (
                login.event_id,
                network.event_id
            ) not in correlated_pairs:
                continue

            for change in config_changes:

                if (
                    network.details.get("dst")
                    != change.component_id
                ):
                    continue

                if (
                    change.actor
                    != login.component_id
                ):
                    continue

                if (
                    network.event_id,
                    change.event_id
                ) not in correlated_pairs:
                    continue

                matched_sequences.append(
                    (login, network, change)
                )

    # Full correlated attack pattern
    if matched_sequences:

        attack_type = "compromised_admin_account"

        possible_entry_points = {
            login.component_id
            for login, _, _ in matched_sequences
        }

        if len(possible_entry_points) == 1:

            entry_point = next(
                iter(possible_entry_points)
            )

        else:
            limitations.append(
                "Multiple possible attack entry points"
            )

        for login, network, change in matched_sequences:

            suspected_components.add(
                login.component_id
            )

            affected_components.add(
                change.component_id
            )

            evidence.update([
                login.event_id,
                network.event_id,
                change.event_id
            ])

        reasons.append(
            "Suspicious login correlated with "
            "network activity and configuration changes"
        )

        limitations.append(
            "Account compromise is suspected "
            "but not independently confirmed"
        )

    # Partial evidence: configuration changes
    elif config_changes:

        attack_type = (
            "suspicious_configuration_change"
        )

        for change in config_changes:

            affected_components.add(
                change.component_id
            )

            evidence.add(change.event_id)

            if change.actor in assets:

                suspected_components.add(
                    change.actor
                )

        reasons.append(
            "Suspicious configuration changes detected"
        )

        limitations.append(
            "Attack entry point could not be established"
        )

    # Partial evidence: network activity
    elif network_events:

        attack_type = "suspicious_network_activity"

        for event in network_events:

            suspected_components.add(
                event.component_id
            )

            destination = event.details.get("dst")

            if (
                isinstance(destination, str)
                and destination in assets
            ):
                suspected_components.add(destination)

            evidence.add(event.event_id)

        reasons.append(
            "Suspicious network activity detected"
        )

        limitations.append(
            "No correlated configuration change found"
        )

    # Insufficient evidence
    else:

        for event in suspicious_logins:

            suspected_components.add(
                event.component_id
            )

            evidence.add(event.event_id)

        limitations.append(
            "Insufficient evidence to classify the attack"
        )

    suspected_components -= affected_components

    return AttackAnalysisResult(
        attack_type=attack_type,
        entry_point=entry_point,
        affected_components=sorted(
            affected_components
        ),
        suspected_components=sorted(
            suspected_components
        ),
        evidence=sorted(evidence),
        reasons=reasons,
        limitations=limitations
    )