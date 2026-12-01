"""בדיקות לתיקופים: עצירת איום, ייחוס IP, ביצוע אוטומטי, ממשק ה-AI ותשתית הביצוע."""
import json
from typing import Any

import httpx
import pytest

from services.common.loader import load_assets
from services.common.schemas import Action, Finding, Investigation
from services.contain.gen_client import GenClient, GenClientError
from services.contain.main import create_app
from services.contain.models import ActionResult
from services.contain.policy import ContainPolicy
from services.contain.service import ContainService, ExecutionNotAllowed
from tests.conftest import ASSETS_PATH, CONTRACTS_DIR, read_example

CONTRACT = read_example("07_options.json")
APPROVED_MODEL = ContainPolicy(full_stop_model_approved=True)
OPTION_KEYS = list(CONTRACT["options"][0])
ACTION_KEYS = list(read_example("08_action.json"))


# ---------- עזרים ----------
def make_service(assets: dict[str, dict[str, Any]] | None = None,
                 policy: ContainPolicy | None = None, ai: Any = None,
                 gen_client: GenClient | None = None) -> ContainService:
    return ContainService(
        assets=assets if assets is not None else load_assets(ASSETS_PATH),
        options_contract=CONTRACT,
        gen_client=gen_client or GenClient("http://127.0.0.1:1", dry_run=True),
        policy=policy or ContainPolicy(),
        ai_advisor=ai,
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


def asset(cid: str, deps: list[str], services: list[str], fallback: str | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {"component_id": cid, "depends_on": deps, "services": services, "ip": "10.9.9.9"}
    if fallback is not None:
        item["fallback"] = fallback
    return item


def isolate_entry(result: dict[str, Any], entry: str = "mgmt-01") -> dict[str, Any]:
    return by_key(result)[("isolate", entry)]


# ---------- 1. עצירת איום: full רק כשכל התנאים מתקיימים ----------
# שונה במכוון: full רק אחרי אישור מודל העצירה של צוות המחולל
def test_full_when_all_conditions_hold() -> None:
    option = isolate_entry(make_service(policy=APPROVED_MODEL).build_options(investigation()))
    assert option["stops_threat"] == "full"
    assert "כל תנאי העצירה המלאה מתקיימים" in option["reason"]


@pytest.mark.parametrize("attack_type", ["malware_infection", "ddos_flood", "something_new"])
def test_reachability_alone_is_not_full(attack_type: str) -> None:
    # אותו גרף ואותה נגישות, אבל סוג תקיפה שלא נבלם רק דרך נקודת הכניסה
    result = make_service().build_options(investigation(attack_type=attack_type))
    assert all(o["stops_threat"] != "full" for o in result["options"])


def test_finding_outside_attack_path_blocks_full() -> None:
    svc = make_service()
    svc.handle_finding(finding(finding_id="f-7", component_id="pk-01", finding="פעילות חריגה בחיישן"))
    option = isolate_entry(svc.build_options(investigation()))
    assert option["stops_threat"] == "partial"
    assert "pk-01" in option["reason"]


def test_affected_outside_attack_path_blocks_full() -> None:
    option = isolate_entry(make_service().build_options(
        investigation(affected_components=["tc-01", "pk-01"])))
    assert option["stops_threat"] == "partial"
    assert "לא full כי" in option["reason"]


def test_incomplete_graph_blocks_full() -> None:
    assets = {
        "root": asset("root", ["ghost"], []),
        "tl": asset("tl", ["root"], ["parking"], "local_fixed_plan"),
    }
    option = isolate_entry(make_service(assets).build_options(
        investigation(entry_point="root", affected_components=["tl"])), "root")
    assert option["stops_threat"] == "partial"


def test_partial_findings_never_full() -> None:
    svc = make_service()
    svc.handle_finding(finding())
    assert all(o["stops_threat"] != "full" for o in svc.get_options("inc-001")["options"])


def test_restore_config_does_not_contain_threat() -> None:
    options = by_key(make_service().build_options(investigation()))
    assert options[("restore_config", "tc-01")]["stops_threat"] == "none"
    assert options[("restore_config", "vms-01")]["stops_threat"] == "none"


def test_affected_actions_are_not_automatically_partial() -> None:
    # switch_to_fallback על רכיב מחוץ למסלול התקיפה לא בולם כלום
    assets = {
        "root": asset("root", [], []),
        "tl": asset("tl", ["root"], ["traffic_flow"], "local_fixed_plan"),
        "sign": asset("sign", [], ["road_info"], "blank"),
    }
    options = by_key(make_service(assets).build_options(
        investigation(entry_point="root", affected_components=["tl", "sign"])))
    assert options[("switch_to_fallback", "tl")]["stops_threat"] == "partial"   # במסלול
    assert options[("switch_to_fallback", "sign")]["stops_threat"] == "none"    # מחוץ למסלול


def test_none_stop_option_is_never_recommended() -> None:
    result = make_service().build_options(investigation())
    assert all(not o["recommended"] for o in result["options"] if o["stops_threat"] == "none")


# ---------- 2. ייחוס IP ----------
@pytest.mark.parametrize("text, expected", [
    ("התחברות מ-203.0.113.7 לחשבון admin", False),                  # IP בלי ייחוס
    ("התחברות מכתובת חיצונית 203.0.113.7 לחשבון admin", True),
    ("attacker source 198.51.100.4 logged in", True),
    ("התוקף פעל מ-10.0.0.5", False),                                 # כתובת של רכיב עירוני
    ("נמצא תוקף. השרת 203.0.113.9 עודכן", False),                   # מילת המפתח במשפט אחר
    ("התחברות חשודה מ-999.1.1.1", False),                            # לא כתובת תקינה
])
def test_block_ip_requires_attributed_address(text: str, expected: bool) -> None:
    svc = make_service()
    svc.handle_finding(finding(finding=text))
    assert (("block_ip", "mgmt-01") in by_key(svc.build_options(investigation()))) is expected


# ---------- 3. ביצוע אוטומטי ----------
def test_auto_execution_disabled_by_default() -> None:
    svc = make_service()
    svc.build_options(investigation())
    record = svc.store.get("inc-001").option_records
    assert not any(svc.is_auto_eligible(r) for r in record.values())
    with pytest.raises(ExecutionNotAllowed):
        svc.prepare_action("inc-001", "opt-1", mode="auto")


def low_risk_assets() -> dict[str, dict[str, Any]]:
    return {"root": asset("root", [], []), "x": asset("x", ["root"], ["parking"], "local_fixed_plan")}


def test_auto_allowed_only_with_complete_confirmed_low_risk() -> None:
    svc = make_service(low_risk_assets(), policy=ContainPolicy(auto_execution_enabled=True,
                                                               full_stop_model_approved=True))
    result = svc.build_options(investigation(entry_point="root", affected_components=["x"]))
    rec = next(o for o in result["options"] if o["recommended"])
    assert rec["risk"] == "low" and rec["stops_threat"] == "full"
    assert svc.prepare_action("inc-001", rec["option_id"], mode="auto").mode == "auto"


def test_auto_refused_when_information_missing() -> None:
    assets = {"root": asset("root", [], []), "x": asset("x", ["root"], ["parking"], "mystery_mode")}
    svc = make_service(assets, policy=ContainPolicy(auto_execution_enabled=True,
                                                    auto_execution_max_risk="medium",
                                                    full_stop_model_approved=True))
    result = svc.build_options(investigation(entry_point="root", affected_components=["x"]))
    rec = next(o for o in result["options"] if o["recommended"])
    with pytest.raises(ExecutionNotAllowed):
        svc.prepare_action("inc-001", rec["option_id"], mode="auto")


def test_auto_refused_without_investigation() -> None:
    svc = make_service(policy=ContainPolicy(auto_execution_enabled=True, auto_execution_max_risk="high"))
    svc.handle_finding(finding())
    for option_id in svc.store.get("inc-001").option_records:
        with pytest.raises(ExecutionNotAllowed):
            svc.prepare_action("inc-001", option_id, mode="auto")


def test_demo_isolation_needs_approval_even_if_auto_enabled() -> None:
    svc = make_service(policy=ContainPolicy(auto_execution_enabled=True))
    svc.build_options(investigation())
    with pytest.raises(ExecutionNotAllowed):
        svc.prepare_action("inc-001", "opt-1", mode="auto")     # medium > low


# ---------- 4. ממשק ה-AI ----------
class FakeAI:
    def __init__(self, answer: Any = None, error: Exception | None = None) -> None:
        self.answer, self.error, self.requests = answer, error, []

    def advise(self, request: dict[str, Any]) -> dict[str, Any]:
        self.requests.append(request)
        if self.error:
            raise self.error
        return self.answer(request) if callable(self.answer) else self.answer


def reversed_ranking(request: dict[str, Any]) -> dict[str, Any]:
    ids = [o["option_id"] for o in request["options"]]
    safe = [o["option_id"] for o in request["options"] if o["may_recommend"]]
    return {"ranking": ids[::-1], "recommended": safe[-1], "explanations": {safe[-1]: "בחירה לפי AI"}}


def test_without_ai_rules_decide() -> None:
    svc = make_service()
    svc.build_options(investigation())
    assert svc.store.get("inc-001").ai_status == "disabled"


def test_ai_request_contains_only_computed_options() -> None:
    ai = FakeAI(answer=lambda r: {"ranking": [o["option_id"] for o in r["options"]]})
    result = make_service(ai=ai).build_options(investigation())
    request = ai.requests[0]
    assert [o["option_id"] for o in request["options"]] == [o["option_id"] for o in result["options"]]
    rules_rec = next(o["option_id"] for o in make_service().build_options(investigation())["options"]
                     if o["recommended"])
    assert request["rule_based"]["recommended"] == rules_rec
    for option in request["options"]:
        assert option["may_recommend"] == (option["risk"] != "high" and option["stops_threat"] != "none")
    json.dumps(request, ensure_ascii=False)   # חייב להיות JSON רגיל


def test_valid_ai_advice_is_applied() -> None:
    svc = make_service(ai=FakeAI(answer=reversed_ranking))
    baseline = make_service().build_options(investigation())
    result = svc.build_options(investigation())
    assert svc.store.get("inc-001").ai_status == "applied"
    assert [o["option_id"] for o in result["options"]] == [o["option_id"] for o in baseline["options"]][::-1]
    rec = [o for o in result["options"] if o["recommended"]]
    assert len(rec) == 1 and "AI: בחירה לפי AI" in rec[0]["reason"]
    # ה-AI לא שינה אף חישוב
    base = {o["option_id"]: o for o in baseline["options"]}
    for o in result["options"]:
        for key in ("action", "target", "stops_threat", "risk", "service_impact"):
            assert o[key] == base[o["option_id"]][key]


def test_ai_may_decline_to_recommend() -> None:
    ai = FakeAI(answer=lambda r: {"ranking": [o["option_id"] for o in r["options"]], "recommended": None})
    result = make_service(ai=ai).build_options(investigation())
    assert not any(o["recommended"] for o in result["options"])


@pytest.mark.parametrize("bad_answer", [
    lambda r: {"ranking": [o["option_id"] for o in r["options"]], "risk": {"opt-8": "low"}},  # שדה אסור
    lambda r: {"ranking": [o["option_id"] for o in r["options"]][1:]},                       # השמטה
    lambda r: {"ranking": [o["option_id"] for o in r["options"]] + ["opt-99"]},              # המצאה
    lambda r: {"ranking": [o["option_id"] for o in r["options"]], "recommended": "opt-99"},
    lambda r: {"ranking": [o["option_id"] for o in r["options"]],
               "recommended": next(o["option_id"] for o in r["options"] if not o["may_recommend"])},
    lambda r: {"ranking": [o["option_id"] for o in r["options"]], "explanations": {"opt-99": "x"}},
    lambda r: ["not", "an", "object"],
])
def test_invalid_ai_advice_falls_back_to_rules(bad_answer: Any) -> None:
    svc = make_service(ai=FakeAI(answer=bad_answer))
    result = svc.build_options(investigation())
    assert svc.store.get("inc-001").ai_status.startswith("fallback")
    assert result == make_service().build_options(investigation())


def test_ai_crash_falls_back_to_rules() -> None:
    svc = make_service(ai=FakeAI(error=TimeoutError("model down")))
    result = svc.build_options(investigation())
    assert svc.store.get("inc-001").ai_status == "fallback: TimeoutError"
    assert result == make_service().build_options(investigation())


def test_ai_explanation_is_truncated() -> None:
    long = lambda r: {"ranking": [o["option_id"] for o in r["options"]],
                      "explanations": {r["options"][0]["option_id"]: "א" * 1000}}
    result = make_service(ai=FakeAI(answer=long)).build_options(investigation())
    explanation = result["options"][0]["reason"].split(" · AI: ")[1]
    assert explanation == "א" * ContainPolicy().ai_explanation_max_chars


def test_output_matches_contract_with_ai() -> None:
    result = make_service(ai=FakeAI(answer=reversed_ranking)).build_options(investigation())
    assert list(result) == list(CONTRACT)
    for option in result["options"]:
        assert list(option) == OPTION_KEYS


# ---------- 5. תשתית ביצוע ----------
# שונה במכוון: action_id דטרמיניסטי (יציב גם אחרי הפעלה מחדש) ולא מונה act-1, act-2...
def test_prepare_action_matches_08_action_contract() -> None:
    svc = make_service()
    svc.build_options(investigation())
    action = svc.prepare_action("inc-001", "opt-1")
    dumped = action.model_dump()
    assert list(dumped) == ACTION_KEYS
    example = read_example("08_action.json")
    assert {k: v for k, v in dumped.items() if k != "action_id"} == \
        {k: v for k, v in example.items() if k != "action_id"}
    assert dumped["action_id"].startswith("act-")


def test_prepare_action_is_idempotent() -> None:
    svc = make_service()
    svc.build_options(investigation())
    assert svc.prepare_action("inc-001", "opt-1") is svc.prepare_action("inc-001", "opt-1")


def test_unknown_or_stale_option_is_refused() -> None:
    svc = make_service()
    with pytest.raises(ExecutionNotAllowed):
        svc.prepare_action("inc-404", "opt-1")
    svc.build_options(investigation())
    stale_id = by_key(svc.get_options("inc-001"))[("restore_config", "vms-01")]["option_id"]
    svc.build_options(investigation(affected_components=["tc-01"]))   # vms-01 כבר לא נפגע
    with pytest.raises(ExecutionNotAllowed):
        svc.prepare_action("inc-001", stale_id)


def counting_transport(responder: Any) -> tuple[httpx.Client, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return responder(request)
    return httpx.Client(transport=httpx.MockTransport(handler)), seen


def test_execute_in_dry_run_sends_nothing() -> None:
    http, seen = counting_transport(lambda r: httpx.Response(500))
    svc = make_service(gen_client=GenClient("http://gen", dry_run=True, http_client=http))
    svc.build_options(investigation())
    svc.receive_approval(read_example("03_approve.json"), source="ctrl")   # שונה: דרוש אישור
    execution = svc.execute_option("inc-001", "opt-1")
    assert execution.status == "dry_run" and execution.result is None and seen == []


def test_service_created_by_app_is_dry_run() -> None:
    assert create_app(CONTRACTS_DIR, ASSETS_PATH).state.service.gen_client.dry_run is True


def test_gen_client_real_send_path_with_mock_transport() -> None:
    expected = read_example("08_action_result.json")
    http, seen = counting_transport(lambda r: httpx.Response(200, json=expected))
    client = GenClient("http://gen:8001/", dry_run=False, http_client=http)
    result = client.send_action(Action.model_validate(read_example("08_action.json")))
    assert result == ActionResult.model_validate(expected)
    assert str(seen[0].url) == "http://gen:8001/gen/action"
    assert json.loads(seen[0].content) == read_example("08_action.json")


@pytest.mark.parametrize("response", [
    httpx.Response(500),
    httpx.Response(200, content=b"not json"),
    httpx.Response(200, json={"action_id": "act-1", "applied": True}),            # חסר שדה
    httpx.Response(200, json={"action_id": "act-9", "applied": True, "target": "mgmt-01",
                              "new_status": "isolated"}),                          # פעולה אחרת
])
def test_gen_client_rejects_bad_answers(response: httpx.Response) -> None:
    http, _ = counting_transport(lambda r: response)
    client = GenClient("http://gen", dry_run=False, http_client=http)
    with pytest.raises(GenClientError):
        client.send_action(Action.model_validate(read_example("08_action.json")))


# ---------- 6. OptionRanker חיצוני: מוגן, עם RuleBasedRanker כגיבוי ----------
from dataclasses import replace as dc_replace  # noqa: E402

from services.contain.ranking import RuleBasedRanker, ScoredOption  # noqa: E402


class CustomRanker:
    """מדמה ranker חיצוני (למשל AI). כל פונקציה ניתנת להחלפה בבדיקה."""
    def __init__(self, rank=None, pick=None) -> None:
        self._rank = rank or (lambda opts: list(reversed(opts)))
        self._pick = pick or (lambda ranked: None)

    def rank(self, options: list[ScoredOption]) -> list[ScoredOption]:
        return self._rank(options)

    def pick_recommended(self, ranked: list[ScoredOption]) -> ScoredOption | None:
        return self._pick(ranked)


def service_with_ranker(ranker: Any) -> ContainService:
    return ContainService(assets=load_assets(ASSETS_PATH), options_contract=CONTRACT,
                          gen_client=GenClient("http://127.0.0.1:1", dry_run=True), ranker=ranker)


def rules_result() -> dict[str, Any]:
    return make_service().build_options(investigation())


def test_default_ranker_is_rules() -> None:
    svc = make_service()
    svc.build_options(investigation())
    assert isinstance(svc.ranker, RuleBasedRanker)
    assert svc.store.get("inc-001").ranker_status == "rules"


def test_valid_custom_ranker_is_used() -> None:
    received: list[str] = []

    def reverse(opts: list[ScoredOption]) -> list[ScoredOption]:
        received.extend(o.option_id for o in opts)
        return list(reversed(opts))

    safe_last = lambda ranked: next(o for o in reversed(ranked) if o.risk != "high" and o.stops_threat != "none")
    svc = service_with_ranker(CustomRanker(rank=reverse, pick=safe_last))
    result = svc.build_options(investigation())
    assert svc.store.get("inc-001").ranker_status == "custom"
    assert [o["option_id"] for o in result["options"]] == received[::-1]      # הסדר של ה-ranker
    assert sum(o["recommended"] for o in result["options"]) == 1
    base = {o["option_id"]: o for o in rules_result()["options"]}
    for o in result["options"]:                                               # החישובים לא
        for key in ("action", "target", "stops_threat", "risk", "service_impact"):
            assert o[key] == base[o["option_id"]][key]


@pytest.mark.parametrize("ranker", [
    CustomRanker(rank=lambda opts: opts[1:]),                                       # משמיט
    CustomRanker(rank=lambda opts: opts + [opts[0]]),                               # כפילות
    CustomRanker(rank=lambda opts: [dc_replace(o, risk="low") for o in opts]),      # משנה סיכון
    CustomRanker(rank=lambda opts: opts + [dc_replace(opts[0], candidate=dc_replace(
        opts[0].candidate, action="shutdown", target="pk-01"))]),                   # ממציא חלופה
    CustomRanker(pick=lambda ranked: next(o for o in ranked if o.risk == "high")),  # ממליץ על high
    CustomRanker(pick=lambda ranked: next(o for o in ranked if o.stops_threat == "none")),
    CustomRanker(pick=lambda ranked: dc_replace(ranked[0])),                        # עותק, לא מהרשימה
    CustomRanker(rank=lambda opts: (_ for _ in ()).throw(TimeoutError("down"))),    # קורס
])
def test_bad_custom_ranker_falls_back_to_rules(ranker: CustomRanker) -> None:
    svc = service_with_ranker(ranker)
    result = svc.build_options(investigation())
    assert svc.store.get("inc-001").ranker_status.startswith("fallback")
    assert result == rules_result()


def test_block_ip_only_on_entry_point() -> None:
    svc = make_service()
    svc.handle_finding(finding(finding="התוקף פעל מכתובת 203.0.113.7"))
    targets = {t for (a, t) in by_key(svc.build_options(investigation(attack_type="malware"))) if a == "block_ip"}
    assert targets == {"mgmt-01"}
