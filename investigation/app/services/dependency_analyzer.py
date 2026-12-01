import networkx as nx

from pydantic import BaseModel

from app.utils.assets_loader import load_assets

from app.services.attack_analyzer import (
    AttackAnalysisResult
)

from app.models.investigation import DependencyImpact


class DependencyAnalysisResult(BaseModel):

    affected_components: list[str]

    at_risk_components: list[str]

    dependency_impact: list[DependencyImpact]

    limitations: list[str]


def build_dependency_graph() -> nx.DiGraph:

    assets = load_assets()

    graph = nx.DiGraph()

    # Add all city components
    for component_id in assets:
        graph.add_node(component_id)

    # Add dependency edges
    for asset in assets.values():

        for dependency in asset.depends_on:

            graph.add_edge(
                dependency,
                asset.component_id
            )

    return graph


def analyze_dependencies(
    attack: AttackAnalysisResult
) -> DependencyAnalysisResult:

    graph = build_dependency_graph()

    limitations = []

    affected_components = set(
        attack.affected_components
    )

    suspected_components = set(
        attack.suspected_components
    )

    at_risk_components = set(
        suspected_components
    )

    dependency_impact = []

    # Starting points for risk propagation
    starting_components = (
        affected_components
        | suspected_components
    )

    if attack.entry_point is not None:

        starting_components.add(
            attack.entry_point
        )

        at_risk_components.add(
            attack.entry_point
        )

    # Analyze dependencies from each starting point
    for component_id in sorted(starting_components):

        if component_id not in graph:

            limitations.append(
                f"Unknown component: {component_id}"
            )

            continue

        paths = nx.single_source_shortest_path(
            graph,
            component_id
        )

        for target, path in sorted(paths.items()):

            # Skip the starting component
            if target == component_id:
                continue

            # Do not classify affected components
            # as merely at risk
            if target in affected_components:
                continue

            at_risk_components.add(target)

            dependency_impact.append(
                DependencyImpact(
                    component_id=target,
                    dependency_path=path,
                    status="at_risk"
                )
            )

    # Keep the categories separate
    at_risk_components -= affected_components

    if not starting_components:

        limitations.append(
            "No starting components available "
            "for dependency analysis"
        )

    return DependencyAnalysisResult(

        affected_components=sorted(
            affected_components
        ),

        at_risk_components=sorted(
            at_risk_components
        ),

        dependency_impact=dependency_impact,

        limitations=limitations
    )