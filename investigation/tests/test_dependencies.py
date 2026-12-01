from app.services.attack_analyzer import (
    AttackAnalysisResult
)

from app.services.dependency_analyzer import (
    build_dependency_graph,
    analyze_dependencies
)


def test_dependency_graph():

    graph = build_dependency_graph()

    assert graph.number_of_nodes() == 6

    assert graph.number_of_edges() == 4

    assert graph.has_edge(
        "mgmt-01", "tc-01"
    )

    assert graph.has_edge(
        "tc-01", "prio-01"
    )


def test_attack_dependencies():

    attack = AttackAnalysisResult(

        attack_type="compromised_admin_account",

        entry_point="mgmt-01",

        affected_components=["tc-01"],

        suspected_components=["mgmt-01"],

        evidence=["evt-001", "evt-002"],

        reasons=[],

        limitations=[]
    )

    result = analyze_dependencies(attack)

    assert result.affected_components == [
        "tc-01"
    ]

    assert result.at_risk_components == [
        "cam-01",
        "mgmt-01",
        "prio-01",
        "vms-01"
    ]

    assert "pk-01" not in (
        result.at_risk_components
    )

    assert any(
        impact.dependency_path == [
            "mgmt-01",
            "tc-01",
            "prio-01"
        ]
        for impact in result.dependency_impact
    )

    assert result.limitations == []


def test_independent_component():

    attack = AttackAnalysisResult(

        attack_type="unknown",

        entry_point=None,

        affected_components=["pk-01"],

        suspected_components=[],

        evidence=[],

        reasons=[],

        limitations=[]
    )

    result = analyze_dependencies(attack)

    assert result.affected_components == [
        "pk-01"
    ]

    assert result.at_risk_components == []

    assert result.dependency_impact == []