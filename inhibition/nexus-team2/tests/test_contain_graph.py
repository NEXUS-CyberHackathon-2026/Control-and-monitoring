"""בדיקות לגרף התלויות וה-DFS של רכיב הבלימה."""
from typing import Any

import pytest
from fastapi.testclient import TestClient

from services.common.loader import load_assets
from services.contain.graph import (
    ComponentInfo,
    DependencyGraph,
    GraphBuildError,
    UnknownComponentError,
)
from services.contain.main import create_app
from tests.conftest import ASSETS_PATH, CONTRACTS_DIR


def make_assets(*items: tuple[str, list[str]]) -> dict[str, dict[str, Any]]:
    """בונה assets מינימלי לבדיקה: (component_id, depends_on)."""
    return {cid: {"component_id": cid, "depends_on": deps} for cid, deps in items}


@pytest.fixture(scope="module")
def graph() -> DependencyGraph:
    return DependencyGraph(load_assets(ASSETS_PATH))


# ---------- assets.json האמיתי ----------
def test_mgmt_direct_and_indirect(graph: DependencyGraph) -> None:
    assert set(graph.find_dependents("mgmt-01")) == {"tc-01", "cam-01", "vms-01", "prio-01"}
    report = graph.analyze_impact("mgmt-01")
    assert set(report.direct) == {"tc-01", "cam-01", "vms-01"}
    assert report.indirect == ("prio-01",)


def test_tc_has_prio_as_dependent(graph: DependencyGraph) -> None:
    assert graph.find_dependents("tc-01") == ("prio-01",)
    assert graph.direct_dependents("tc-01") == ("prio-01",)


def test_pk_has_no_dependents(graph: DependencyGraph) -> None:
    assert graph.find_dependents("pk-01") == ()
    report = graph.analyze_impact("pk-01")
    assert report.potentially_affected == () and report.components == {}


def test_services_and_fallback(graph: DependencyGraph) -> None:
    assert graph.component_info("tc-01") == ComponentInfo("tc-01", ("traffic_flow",), "local_fixed_plan")
    assert graph.component_info("prio-01").fallback == "manual_from_dispatch"
    assert graph.component_info("cam-01").fallback == "none"   # מוחזר כמו שהוא, בלי פרשנות
    assert graph.component_info("mgmt-01") == ComponentInfo("mgmt-01", (), None)  # אין שדה fallback


def test_impact_includes_services_and_fallbacks(graph: DependencyGraph) -> None:
    report = graph.analyze_impact("mgmt-01")
    assert report.components["vms-01"].services == ("road_info",)
    assert report.components["vms-01"].fallback == "blank"
    assert set(report.components) == set(report.potentially_affected)


def test_potential_vs_confirmed(graph: DependencyGraph) -> None:
    # כמו affected_components ב-06_investigation.json
    report = graph.analyze_impact("mgmt-01", observed_affected=["tc-01", "vms-01"])
    assert set(report.confirmed_affected) == {"tc-01", "vms-01"}
    assert set(report.unconfirmed) == {"cam-01", "prio-01"}
    assert report.observed_outside_graph == ()


def test_observed_outside_graph(graph: DependencyGraph) -> None:
    report = graph.analyze_impact("tc-01", observed_affected=["pk-01"])
    assert report.confirmed_affected == ()
    assert report.observed_outside_graph == ("pk-01",)


# ---------- מקרי קצה ----------
def test_cycle_terminates_without_source() -> None:
    g = DependencyGraph(make_assets(("a", ["c"]), ("b", ["a"]), ("c", ["b"])))
    assert set(g.find_dependents("a")) == {"b", "c"}


def test_self_dependency() -> None:
    g = DependencyGraph(make_assets(("a", ["a"]), ("b", ["a"])))
    assert g.find_dependents("a") == ("b",)
    assert g.direct_dependents("a") == ("b",)


def test_diamond_no_duplicates() -> None:
    #   a -> b -> d ,  a -> c -> d
    g = DependencyGraph(make_assets(("a", []), ("b", ["a"]), ("c", ["a"]), ("d", ["b", "c"])))
    found = g.find_dependents("a")
    assert sorted(found) == ["b", "c", "d"] and len(found) == 3
    report = g.analyze_impact("a")
    assert set(report.direct) == {"b", "c"} and report.indirect == ("d",)


def test_duplicate_dependency_entries() -> None:
    g = DependencyGraph(make_assets(("a", []), ("b", ["a", "a"])))
    assert g.direct_dependents("a") == ("b",)


def test_unknown_component() -> None:
    g = DependencyGraph(make_assets(("a", [])))
    for call in (g.find_dependents, g.direct_dependents, g.component_info, g.analyze_impact):
        with pytest.raises(UnknownComponentError):
            call("zz-99")


def test_unknown_observed_component(graph: DependencyGraph) -> None:
    with pytest.raises(UnknownComponentError):
        graph.analyze_impact("mgmt-01", observed_affected=["zz-99"])


def test_empty_graph() -> None:
    g = DependencyGraph({})
    assert len(g) == 0
    with pytest.raises(UnknownComponentError):
        g.find_dependents("mgmt-01")


def test_dependency_on_unknown_component_is_skipped() -> None:
    g = DependencyGraph(make_assets(("a", []), ("b", ["a", "ghost"])))
    assert g.invalid_dependencies == [("b", "ghost")]
    assert g.find_dependents("a") == ("b",)


@pytest.mark.parametrize("bad", ["mgmt-01", None, [1, 2]])
def test_invalid_depends_on_type(bad: Any) -> None:
    with pytest.raises(GraphBuildError):
        DependencyGraph({"a": {"component_id": "a", "depends_on": bad}})


def test_missing_depends_on_means_no_dependencies() -> None:
    g = DependencyGraph({"a": {"component_id": "a"}, "b": {"component_id": "b", "depends_on": ["a"]}})
    assert g.find_dependents("a") == ("b",)


def test_deep_chain_no_recursion_limit() -> None:
    n = 5000  # עמוק יותר ממגבלת הרקורסיה של Python
    items = [("n0", [])] + [(f"n{i}", [f"n{i - 1}"]) for i in range(1, n)]
    assert len(DependencyGraph(make_assets(*items)).find_dependents("n0")) == n - 1


# ---------- שילוב בשירות ----------
def test_graph_built_once_at_startup() -> None:
    app = create_app(CONTRACTS_DIR, ASSETS_PATH)
    service = app.state.service
    graph_before = service.graph
    client = TestClient(app)
    client.get("/health")
    assert service.graph is graph_before
    assert set(service.graph.find_dependents("mgmt-01")) == {"tc-01", "cam-01", "vms-01", "prio-01"}
