"""בדיקות ללוגיקת הבלימה הדינמית: חלופות, השפעה, סיכון, דירוג וניהול אירועים."""
import copy
from typing import Any

import pytest
from fastapi.testclient import TestClient

from services.common.loader import load_assets
from services.common.schemas import Finding, Investigation
from services.contain.gen_client import GenClient
from services.contain.main import create_app
from services.contain.policy import ContainPolicy
from services.contain.service import ContainService
from tests.conftest import ASSETS_PATH, CONTRACTS_DIR, read_example

ACTIONS = {"isolate", "block_ip", "reset_credentials", "restore_config", "switch_to_fallback", "shutdown"}


# ---------- עזרים ----------
def make_service(assets: dict[str, dict[str, Any]] | None = None,
                 policy: ContainPolicy | None = None) -> ContainService:
    kwargs = {"policy": policy} if policy else {}
    return ContainService(
        assets=assets if assets is not None else load_assets(ASSETS_PATH),
        options_contract=read_example("07_options.json"),
        gen_client=GenClient("http://127.0.0.1:1", dry_run=True),
        **kwargs,
    )


def investigation(**changes: Any) -> Investigation:
    data = read_example("06_investigation.json")
    data.update(changes)
    return Investigation.model_validate(data)


def finding(**changes: Any) -> Finding:
    data = read_example("06_finding.json")
    data.update(changes)
    return Finding.model_validate(data)


def by_key(result: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    return {(o["action"], o["target"]): o for o in result["options"]}


def recommended(result: dict[str, Any]) -> list[dict[str, Any]]:
    return [o for o in result["options"] if o["recommended"]]


def asset(cid: str, deps: list[str], services: list[str], fallback: str | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {"component_id": cid, "depends_on": deps, "services": services, "ip": "10.9.9.9"}
    if fallback is not None:
        item["fallback"] = fallback
    return item


@pytest.fixture
def service() -> ContainService:
    return make_service()


# ---------- תרחיש הדמו ----------
# שונה במכוון: full דורש עכשיו אישור של מודל העצירה (full_stop_model_approved).
# הבדיקה מאשרת אותו כדי לבדוק את תרחיש הדמו כפי שיהיה אחרי האישור.
def test_demo_recommends_isolating_entry_point() -> None:
    result = make_service(policy=ContainPolicy(full_stop_model_approved=True)).build_options(investigation())
    rec = recommended(result)
    assert len(rec) == 1
    assert (rec[0]["action"], rec[0]["target"]) == ("isolate", "mgmt-01")
    assert rec[0]["stops_threat"] == "full"
    assert result["options"][0] == rec[0]   # הממולצת ראשונה


def test_demo_shutdown_traffic_light_is_high_risk(service: ContainService) -> None:
    option = by_key(service.build_options(investigation()))[("shutdown", "tc-01")]
    assert option["stops_threat"] == "partial"
    assert option["risk"] == "high"
    assert option["service_impact"] == ["traffic_flow", "emergency_priority"]
    assert option["recommended"] is False


def test_demo_isolation_impact_is_reported_not_hidden(service: ContainService) -> None:
    # הסתירה מול 07_options.json: לפי assets.json לבידוד mgmt-01 יש השפעה
    option = by_key(service.build_options(investigation()))[("isolate", "mgmt-01")]
    assert set(option["service_impact"]) == {"traffic_flow", "video_monitoring", "road_info"}
    assert option["risk"] == "medium"
    assert "emergency_priority" in option["reason"]   # בסיכון, אבל לא ב-service_impact


def test_output_values_are_from_allowed_sets(service: ContainService) -> None:
    for option in service.build_options(investigation())["options"]:
        assert option["action"] in ACTIONS
        assert option["stops_threat"] in {"full", "partial", "none"}
        assert option["risk"] in {"low", "medium", "high"}
        assert option["target"] in service.graph
        assert isinstance(option["reason"], str) and option["reason"]


# ---------- סוגי תקיפה ----------
def test_no_block_ip_without_ip_in_input(service: ContainService) -> None:
    assert all(o["action"] != "block_ip" for o in service.build_options(investigation())["options"])


# שונה במכוון: IP שסתם מופיע בטקסט כבר לא מספיק; הכתובת צריכה להיות מיוחסת לתוקף
def test_block_ip_when_attacker_ip_appears_in_input(service: ContainService) -> None:
    service.handle_finding(finding(finding="התחברות מכתובת חיצונית 203.0.113.7 לחשבון admin"))
    option = by_key(service.build_options(investigation()))[("block_ip", "mgmt-01")]
    assert "203.0.113.7" in option["reason"]
    assert option["stops_threat"] == "partial"


def test_asset_ip_is_not_treated_as_attacker(service: ContainService) -> None:
    result = service.build_options(investigation(summary="שינוי מ-10.0.0.5 (שרת הניהול)"))
    assert ("block_ip", "mgmt-01") not in by_key(result)


def test_reset_credentials_only_for_account_compromise(service: ContainService) -> None:
    assert ("reset_credentials", "mgmt-01") in by_key(service.build_options(investigation()))
    other = make_service().build_options(investigation(attack_type="malware_infection"))
    assert ("reset_credentials", "mgmt-01") not in by_key(other)
    assert ("isolate", "tc-01") in by_key(other)          # malware: בידוד גם של נפגעים


def test_dos_without_ip_has_only_fallback_actions(service: ContainService) -> None:
    result = service.build_options(investigation(attack_type="ddos_flood"))
    assert {o["action"] for o in result["options"]} == {"switch_to_fallback"}


def test_unknown_attack_type_never_full(service: ContainService) -> None:
    result = service.build_options(investigation(attack_type="something_new"))
    assert all(o["stops_threat"] != "full" for o in result["options"])


# ---------- תלויות ו-fallback ----------
def test_indirect_dependency_affects_service() -> None:
    assets = {
        "root": asset("root", [], []),
        "mid": asset("mid", ["root"], ["traffic_flow"], "none"),
        "leaf": asset("leaf", ["mid"], ["parking"], "local_fixed_plan"),
    }
    svc = make_service(assets)
    option = by_key(svc.build_options(investigation(entry_point="root", affected_components=["mid"])))[("isolate", "root")]
    assert option["service_impact"] == ["traffic_flow", "parking"]   # mid מושבת -> leaf ב-fallback
    assert option["risk"] == "high"


def test_degraded_parent_puts_child_at_risk_not_impacted() -> None:
    assets = {
        "root": asset("root", [], []),
        "mid": asset("mid", ["root"], ["parking"], "local_fixed_plan"),
        "leaf": asset("leaf", ["mid"], ["emergency_priority"], "none"),
    }
    option = by_key(make_service(assets).build_options(
        investigation(entry_point="root", affected_components=["mid"])))[("isolate", "root")]
    assert option["service_impact"] == ["parking"]          # leaf רק בסיכון
    assert option["risk"] == "medium"                        # שירות קריטי בסיכון


@pytest.mark.parametrize("fallback, expected_risk", [
    ("local_fixed_plan", "medium"),       # traffic_flow פועל חלקית
    ("manual_from_dispatch", "medium"),
    ("blank", "high"),                    # traffic_flow אבד
    ("none", "high"),
])
def test_fallback_modes_drive_risk(fallback: str, expected_risk: str) -> None:
    assets = {"root": asset("root", [], []), "tl": asset("tl", ["root"], ["traffic_flow"], fallback)}
    option = by_key(make_service(assets).build_options(
        investigation(entry_point="root", affected_components=["tl"])))[("isolate", "root")]
    assert option["risk"] == expected_risk


def test_switch_to_fallback_not_offered_without_fallback(service: ContainService) -> None:
    result = service.build_options(investigation(attack_type="ddos", entry_point="mgmt-01",
                                                 affected_components=["cam-01"]))
    assert ("switch_to_fallback", "cam-01") not in by_key(result)   # fallback = none


def test_non_disconnecting_actions_have_no_impact(service: ContainService) -> None:
    options = by_key(service.build_options(investigation()))
    for key in [("reset_credentials", "mgmt-01"), ("restore_config", "tc-01")]:
        assert options[key]["service_impact"] == [] and options[key]["risk"] == "low"


def test_non_critical_service_loss_is_medium() -> None:
    assets = {"root": asset("root", [], []), "cam": asset("cam", ["root"], ["video_monitoring"], "none")}
    option = by_key(make_service(assets).build_options(
        investigation(entry_point="root", affected_components=["cam"])))[("isolate", "root")]
    assert option["risk"] == "medium"


# ---------- מידע חסר ----------
def test_unknown_fallback_raises_risk_floor() -> None:
    assets = {"root": asset("root", [], []), "x": asset("x", ["root"], ["parking"], "mystery_mode")}
    option = by_key(make_service(assets).build_options(
        investigation(entry_point="root", affected_components=["x"])))[("isolate", "root")]
    assert option["risk"] == "medium"
    assert "מידע חסר" in option["reason"]


def test_broken_dependency_graph_is_never_low() -> None:
    assets = {"root": asset("root", ["ghost"], []), "x": asset("x", ["root"], ["parking"], "local_fixed_plan")}
    result = make_service(assets).build_options(investigation(entry_point="root", affected_components=["x"]))
    assert all(o["risk"] != "low" for o in result["options"])


def test_entry_point_not_in_graph_gives_no_entry_actions() -> None:
    svc = make_service()
    result = svc.build_options(investigation(entry_point="zz-99"))
    assert all(o["target"] != "zz-99" for o in result["options"])
    assert all(o["stops_threat"] != "full" for o in result["options"])


def test_no_candidates_means_no_recommendation() -> None:
    svc = make_service()
    result = svc.build_options(investigation(attack_type="ddos", entry_point="pk-01", affected_components=[]))
    assert result["options"] == [] and recommended(result) == []


def test_no_forced_recommendation_when_all_high_risk() -> None:
    assets = {"tl": asset("tl", [], ["traffic_flow"], "none")}
    result = make_service(assets).build_options(
        investigation(attack_type="malware", entry_point="tl", affected_components=[]))
    assert result["options"] and all(o["risk"] == "high" for o in result["options"])
    assert recommended(result) == []


def test_affected_outside_entry_reach_is_partial() -> None:
    svc = make_service()
    option = by_key(svc.build_options(investigation(affected_components=["tc-01", "pk-01"])))[("isolate", "mgmt-01")]
    assert option["stops_threat"] == "partial"


# ---------- גרף מעגלי ----------
def test_cyclic_graph_terminates() -> None:
    assets = {
        "a": asset("a", ["c"], ["traffic_flow"], "local_fixed_plan"),
        "b": asset("b", ["a"], ["parking"], "none"),
        "c": asset("c", ["b"], ["road_info"], "blank"),
    }
    result = make_service(assets).build_options(investigation(entry_point="a", affected_components=["b"]))
    option = by_key(result)[("isolate", "a")]
    assert set(option["service_impact"]) == {"traffic_flow", "parking", "road_info"}


# ---------- ניהול אירועים ----------
def test_duplicate_finding_is_ignored(service: ContainService) -> None:
    service.handle_finding(finding())
    service.handle_finding(finding())
    assert len(service.findings_by_incident["inc-001"]) == 1


def test_partial_findings_build_preliminary_options(service: ContainService) -> None:
    service.handle_finding(finding())
    prelim = service.get_options("inc-001")
    assert prelim is not None and prelim["options"]
    assert all(o["stops_threat"] != "full" for o in prelim["options"])   # אין חקירה מלאה


def test_old_finding_does_not_override_investigation(service: ContainService) -> None:
    full = service.build_options(investigation())
    service.handle_finding(finding(finding_id="f-9", component_id="cam-01", finding="ממצא ישן"))
    after = service.get_options("inc-001")
    assert after == full   # החקירה המלאה נשארת מקור האמת


def test_option_ids_stable_across_updates(service: ContainService) -> None:
    service.handle_finding(finding())
    prelim_id = by_key(service.get_options("inc-001"))[("isolate", "mgmt-01")]["option_id"]
    first = by_key(service.build_options(investigation()))
    second = by_key(service.build_options(investigation(affected_components=["tc-01"])))
    assert first[("isolate", "mgmt-01")]["option_id"] == prelim_id
    assert second[("isolate", "mgmt-01")]["option_id"] == prelim_id
    assert second[("restore_config", "tc-01")]["option_id"] == first[("restore_config", "tc-01")]["option_id"]


def test_update_replaces_options_not_appends(service: ContainService) -> None:
    service.build_options(investigation())
    updated = service.build_options(investigation(affected_components=["tc-01"]))
    assert ("restore_config", "vms-01") not in by_key(updated)
    keys = [(o["action"], o["target"]) for o in updated["options"]]
    assert len(keys) == len(set(keys))


def test_separate_incidents_are_independent(service: ContainService) -> None:
    a = service.build_options(investigation(incident_id="inc-001"))
    b = service.build_options(investigation(incident_id="inc-002", attack_type="ddos", affected_components=["tc-01"]))
    assert a["incident_id"] == "inc-001" and b["incident_id"] == "inc-002"
    assert service.get_options("inc-001") == a
    assert by_key(a) != by_key(b)


def test_output_changes_with_input(service: ContainService) -> None:
    first = service.build_options(investigation())
    second = make_service().build_options(investigation(attack_type="ddos", affected_components=["tc-01"]))
    assert first["options"] != second["options"]


def test_returned_result_cannot_corrupt_state(service: ContainService) -> None:
    result = service.build_options(investigation())
    snapshot = copy.deepcopy(result)
    result["options"].clear()
    assert service.get_options("inc-001") == snapshot


# ---------- מדיניות ניתנת להחלפה ----------
def test_policy_is_swappable() -> None:
    strict = ContainPolicy(fallback_outcome={"local_fixed_plan": "lost", "manual_from_dispatch": "lost",
                                             "blank": "lost", "none": "lost"})
    option = by_key(make_service(policy=strict).build_options(investigation()))[("isolate", "mgmt-01")]
    assert option["risk"] == "high" and option["recommended"] is False


# ---------- אין שליחה למחולל ----------
def test_nothing_is_sent_to_generator(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_: Any, **__: Any) -> None:
        raise AssertionError("send_action must not be called")
    monkeypatch.setattr(GenClient, "send_action", fail)
    client = TestClient(create_app(CONTRACTS_DIR, ASSETS_PATH))
    assert client.post("/contain/finding", json=read_example("06_finding.json")).status_code == 200
    assert client.post("/contain", json=read_example("06_investigation.json")).status_code == 200


def test_endpoint_returns_dynamic_recommendation() -> None:
    client = TestClient(create_app(CONTRACTS_DIR, ASSETS_PATH))
    body = client.post("/contain", json=read_example("06_investigation.json")).json()
    rec = recommended(body)
    assert len(rec) == 1 and rec[0]["target"] == "mgmt-01"
