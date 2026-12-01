"""
בדיקות לסגירת רכיב הבלימה: אישור, ביצוע, מצבי ביצוע, תשובות מחולל, IP, מודל עצירה ו-AI.
אין כאן רשת אמיתית: המחולל מדומה עם httpx.MockTransport.
"""
import threading
import time
from typing import Any

import httpx
import pytest

from services.common.loader import load_assets
from services.common.schemas import Finding, Investigation
from services.contain.gen_client import GenClient
from services.contain.incidents import extract_attacker_ips
from services.contain.policy import ContainPolicy
from services.contain.service import (
    ApprovalRejected,
    ContainService,
    ExecutionNotAllowed,
    stable_action_id,
)
from tests.conftest import ASSETS_PATH, read_example

CONTRACT = read_example("07_options.json")
DEFAULT = ContainPolicy()
APPROVED_MODEL = ContainPolicy(full_stop_model_approved=True)


# ---------- עזרים ----------
class FakeGen:
    """מחולל מדומה: סופר בקשות ומחזיר תשובה לפי responder."""
    def __init__(self, responder: Any = None) -> None:
        self.requests: list[httpx.Request] = []
        self.responder = responder or self.applied

    @staticmethod
    def applied(request: httpx.Request, applied: bool = True) -> httpx.Response:
        body = httpx.Request("POST", "/").read() if False else None  # noqa: F841
        import json
        sent = json.loads(request.content)
        return httpx.Response(200, json={"action_id": sent["action_id"], "applied": applied,
                                         "target": sent["target"], "new_status": "isolated"})

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.responder(request)

    def client(self) -> GenClient:
        return GenClient("http://gen", dry_run=False,
                         http_client=httpx.Client(transport=httpx.MockTransport(self.handler)))


def make_service(policy: ContainPolicy = DEFAULT, gen: FakeGen | None = None,
                 ai: Any = None) -> ContainService:
    return ContainService(
        assets=load_assets(ASSETS_PATH), options_contract=CONTRACT,
        gen_client=gen.client() if gen else GenClient("http://127.0.0.1:1", dry_run=True),
        policy=policy, ai_advisor=ai)


def investigation(**changes: Any) -> Investigation:
    data = read_example("06_investigation.json")
    data.update(changes)
    return Investigation.model_validate(data)


def finding(**changes: Any) -> Finding:
    data = read_example("06_finding.json")
    data.update(changes)
    return Finding.model_validate(data)


def option_id(svc: ContainService, action: str, target: str, incident: str = "inc-001") -> str:
    return next(o["option_id"] for o in svc.get_options(incident)["options"]
                if (o["action"], o["target"]) == (action, target))


def approve(svc: ContainService, oid: str, incident: str = "inc-001", **kw: Any):
    return svc.receive_approval({"incident_id": incident, "option_id": oid, "approved_by": "operator"},
                                source=kw.pop("source", "ctrl"), **kw)


def ready(gen: FakeGen | None = None, policy: ContainPolicy = DEFAULT) -> tuple[ContainService, str]:
    """שירות עם חקירת הדמו ובידוד mgmt-01 מאושר."""
    svc = make_service(policy, gen)
    svc.build_options(investigation())
    oid = option_id(svc, "isolate", "mgmt-01")
    approve(svc, oid)
    return svc, oid


# ---------- הכנה וביצוע ----------
def test_prepare_does_not_execute() -> None:
    gen = FakeGen()
    svc = make_service(gen=gen)
    svc.build_options(investigation())
    oid = option_id(svc, "isolate", "mgmt-01")
    action = svc.prepare_action("inc-001", oid)
    assert svc.get_execution("inc-001", action.action_id).status == "prepared"
    assert gen.requests == []
    approve(svc, oid)                                         # הכנה לא חוסמת אישור/ביצוע
    assert svc.execute_option("inc-001", oid).status == "applied"
    assert len(gen.requests) == 1


def test_execute_without_approval_is_refused() -> None:
    gen = FakeGen()
    svc = make_service(gen=gen)
    svc.build_options(investigation())
    with pytest.raises(ExecutionNotAllowed, match="no approval"):
        svc.execute_option("inc-001", option_id(svc, "isolate", "mgmt-01"))
    assert gen.requests == []


def test_valid_approval_executes_and_stores_result() -> None:
    gen = FakeGen()
    svc, oid = ready(gen)
    execution = svc.execute_option("inc-001", oid)
    assert execution.status == "applied" and execution.attempts == 1
    assert execution.result is not None and execution.result.new_status == "isolated"
    assert execution.result.action_id == execution.action.action_id
    assert svc.get_execution("inc-001", execution.action.action_id) is execution


def test_untrusted_source_is_rejected() -> None:
    svc = make_service()
    svc.build_options(investigation())
    with pytest.raises(ApprovalRejected, match="not trusted"):
        approve(svc, option_id(svc, "isolate", "mgmt-01"), source="frontend")


def test_approval_contract_is_validated() -> None:
    svc = make_service()
    svc.build_options(investigation())
    with pytest.raises(ValueError):
        svc.receive_approval({"incident_id": "inc-001", "option_id": "opt-1", "approved_by": ""}, source="ctrl")


def test_stale_approval_after_investigation_update() -> None:
    gen = FakeGen()
    svc, oid = ready(gen, APPROVED_MODEL)
    # חקירה חדשה: pk-01 נפגע מחוץ למסלול -> stops_threat של הבידוד יורד מ-full ל-partial
    svc.build_options(investigation(affected_components=["tc-01", "vms-01", "pk-01"]))
    assert option_id(svc, "isolate", "mgmt-01") == oid
    with pytest.raises(ExecutionNotAllowed, match="older version"):
        svc.execute_option("inc-001", oid)
    assert gen.requests == []
    approve(svc, oid)                                          # אישור מחדש לגרסה החדשה
    assert svc.execute_option("inc-001", oid).status == "applied"


def test_approval_for_version_operator_did_not_see_is_rejected() -> None:
    svc = make_service()
    svc.build_options(investigation())
    oid = option_id(svc, "isolate", "mgmt-01")
    seen_version = svc.get_option_version("inc-001", oid)
    svc.build_options(investigation(affected_components=["tc-01", "vms-01", "pk-01"]))
    svc.handle_finding(finding(finding_id="f-8", component_id="pk-01", finding="x"))
    if svc.get_option_version("inc-001", oid) != seen_version:
        with pytest.raises(ApprovalRejected, match="changed"):
            approve(svc, oid, option_version=seen_version)
    assert approve(svc, oid, option_version=svc.get_option_version("inc-001", oid))


def test_option_that_does_not_exist() -> None:
    svc = make_service()
    svc.build_options(investigation())
    with pytest.raises(ApprovalRejected):
        approve(svc, "opt-99")
    with pytest.raises(ApprovalRejected, match="unknown incident"):
        approve(svc, "opt-1", incident="inc-404")
    with pytest.raises(ExecutionNotAllowed):
        svc.execute_option("inc-001", "opt-99")


def test_option_of_another_incident() -> None:
    gen = FakeGen()
    svc = make_service(gen=gen)
    svc.build_options(investigation())                                          # 8 חלופות
    svc.build_options(investigation(incident_id="inc-002", attack_type="ddos",
                                    affected_components=["tc-01"]))              # חלופה אחת
    second_ids = {o["option_id"] for o in svc.get_options("inc-002")["options"]}
    only_in_first = next(o["option_id"] for o in svc.get_options("inc-001")["options"]
                         if o["option_id"] not in second_ids)
    with pytest.raises(ApprovalRejected):
        approve(svc, only_in_first, incident="inc-002")
    approve(svc, "opt-1")                                                        # אישור ל-inc-001
    second_opt1 = option_id(svc, "switch_to_fallback", "tc-01", "inc-002")
    with pytest.raises(ExecutionNotAllowed, match="no approval"):
        svc.execute_option("inc-002", second_opt1)                               # לא עובר לאירוע אחר
    assert gen.requests == []


def test_identical_requests_send_once() -> None:
    gen = FakeGen()
    svc, oid = ready(gen)
    first = svc.execute_option("inc-001", oid)
    second = svc.execute_option("inc-001", oid)
    assert first is second and first.status == "applied"
    assert len(gen.requests) == 1


def test_approval_after_success_is_rejected() -> None:
    svc, oid = ready(FakeGen())
    svc.execute_option("inc-001", oid)
    with pytest.raises(ApprovalRejected, match="already sent"):
        approve(svc, oid)


def test_parallel_requests_send_once() -> None:
    release = threading.Event()

    def slow(request: httpx.Request) -> httpx.Response:
        release.wait(timeout=5)
        return FakeGen.applied(request)

    gen = FakeGen(slow)
    svc, oid = ready(gen)
    results: list[Any] = []
    threads = [threading.Thread(target=lambda: results.append(svc.execute_option("inc-001", oid)))
               for _ in range(2)]
    for t in threads:
        t.start()
    deadline = time.time() + 5
    while len(results) < 1 and time.time() < deadline:   # השנייה חוזרת מיד עם pending
        time.sleep(0.01)
    release.set()
    for t in threads:
        t.join(timeout=5)
    assert len(gen.requests) == 1
    assert results[0] is results[1]
    assert results[0].status == "applied"


def test_action_id_is_stable_and_unique() -> None:
    a = stable_action_id("inc-001", "isolate", "mgmt-01")
    assert a == stable_action_id("inc-001", "isolate", "mgmt-01")          # גם אחרי הפעלה מחדש
    assert a != stable_action_id("inc-002", "isolate", "mgmt-01")
    assert a != stable_action_id("inc-001", "shutdown", "mgmt-01")
    svc1, oid1 = ready()
    svc2, oid2 = ready()                                                      # "הפעלה מחדש"
    assert svc1.prepare_action("inc-001", oid1).action_id == svc2.prepare_action("inc-001", oid2).action_id


# ---------- מצבי ביצוע ותשובות המחולל ----------
def test_applied_false_is_rejected_and_not_resent() -> None:
    gen = FakeGen(lambda r: FakeGen.applied(r, applied=False))
    svc, oid = ready(gen)
    execution = svc.execute_option("inc-001", oid)
    assert execution.status == "rejected" and execution.result.applied is False
    assert svc.execute_option("inc-001", oid) is execution and len(gen.requests) == 1


def test_timeout_is_unknown_and_never_retried() -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("no answer", request=request)

    gen = FakeGen(timeout)
    svc, oid = ready(gen)
    execution = svc.execute_option("inc-001", oid)
    assert execution.status == "unknown" and "timeout" in execution.error
    assert svc.execute_option("inc-001", oid).status == "unknown"
    assert len(gen.requests) == 1                                              # אין retry


@pytest.mark.parametrize("responder, expected", [
    (lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused", request=r)), "failed"),
    (lambda r: (_ for _ in ()).throw(httpx.ConnectTimeout("slow", request=r)), "failed"),
    (lambda r: (_ for _ in ()).throw(httpx.RemoteProtocolError("dropped", request=r)), "unknown"),
    (lambda r: httpx.Response(400), "failed"),
    (lambda r: httpx.Response(409), "unknown"),
    (lambda r: httpx.Response(500), "unknown"),
    (lambda r: httpx.Response(200, content=b"not json"), "unknown"),
    (lambda r: httpx.Response(200, json={"applied": True}), "unknown"),
    (lambda r: httpx.Response(200, json={"action_id": "act-other", "applied": True,
                                         "target": "mgmt-01", "new_status": "isolated"}), "unknown"),
    (lambda r: httpx.Response(200, json={"action_id": __import__("json").loads(r.content)["action_id"],
                                         "applied": True, "target": "tc-01",
                                         "new_status": "isolated"}), "unknown"),
])
def test_generator_failures_set_status(responder: Any, expected: str) -> None:
    gen = FakeGen(responder)
    svc, oid = ready(gen)
    execution = svc.execute_option("inc-001", oid)
    assert execution.status == expected and execution.error
    assert svc.execute_option("inc-001", oid) is execution and len(gen.requests) == 1


def test_dry_run_status() -> None:
    svc, oid = ready()                                                       # GenClient ב-dry_run
    execution = svc.execute_option("inc-001", oid)
    assert execution.status == "dry_run" and execution.result is None


# ---------- ביצוע אוטומטי ----------
def test_auto_execution_blocked_by_default() -> None:
    gen = FakeGen()
    svc = make_service(gen=gen)
    svc.build_options(investigation())
    for oid in svc.store.get("inc-001").option_records:
        with pytest.raises(ExecutionNotAllowed):
            svc.execute_option("inc-001", oid, mode="auto")
    assert gen.requests == []


class PickAI:
    """AI שממליץ על חלופה מסוימת (תקינה) במקום ההמלצה של החוקים."""
    def __init__(self, action: str, target: str) -> None:
        self.key = (action, target)

    def advise(self, request: dict[str, Any]) -> dict[str, Any]:
        chosen = next(o["option_id"] for o in request["options"]
                      if (o["action"], o["target"]) == self.key)
        return {"ranking": [o["option_id"] for o in request["options"]], "recommended": chosen}


def test_ai_only_recommendation_is_not_auto_executed() -> None:
    policy = ContainPolicy(auto_execution_enabled=True, auto_execution_max_risk="medium")
    svc = make_service(policy, ai=PickAI("switch_to_fallback", "tc-01"))
    svc.build_options(investigation())
    assert svc.store.get("inc-001").ai_status == "applied"
    oid = option_id(svc, "switch_to_fallback", "tc-01")
    record = svc.store.get("inc-001").option_records[oid]
    assert record.recommended and not record.rule_recommended
    with pytest.raises(ExecutionNotAllowed):
        svc.execute_option("inc-001", oid, mode="auto")


# ---------- block_ip ----------
@pytest.mark.parametrize("text", [
    "השרת 203.0.113.9 הותקף על ידי תוקף",                     # הכתובת של הקורבן
    "התוקף התחבר אל 203.0.113.9",                              # יעד, לא מקור
    "attacker traffic to 203.0.113.9",
    "תוקף חשוד: 203.0.113.9",                                  # אין סימון מקור מפורש
    "התוקף פעל מכתובת 127.0.0.1",                              # loopback
    "התוקף פעל מכתובת 10.1.0.11",                              # רכיב עירוני (tc-01)
    "התוקף פעל מכתובת 300.1.1.1",                              # לא כתובת תקינה
    "התוקף פעל מכתובת 203.0.113.7 ומכתובת 198.51.100.4",       # שתי כתובות: לא מנחשים
])
def test_ip_misattribution(text: str) -> None:
    asset_ips = {a["ip"] for a in load_assets(ASSETS_PATH).values()}
    assert extract_attacker_ips([text], asset_ips, DEFAULT) == ()


@pytest.mark.parametrize("text", [
    "התוקף פעל מכתובת 203.0.113.7",
    "התחברות חשודה מ-203.0.113.7",
    "attacker source 203.0.113.7",
])
def test_ip_explicit_source(text: str) -> None:
    assert extract_attacker_ips([text], set(), DEFAULT) == ("203.0.113.7",)


def test_two_sources_across_findings_are_ambiguous() -> None:
    svc = make_service()
    svc.handle_finding(finding(finding_id="f-1", finding="התוקף פעל מכתובת 203.0.113.7"))
    svc.handle_finding(finding(finding_id="f-2", finding="התוקף פעל מכתובת 198.51.100.4"))
    result = svc.build_options(investigation())
    assert all(o["action"] != "block_ip" for o in result["options"])


def test_block_ip_is_shown_but_blocked_until_contract_agreed() -> None:
    gen = FakeGen()
    svc = make_service(gen=gen)
    svc.handle_finding(finding(finding="התוקף פעל מכתובת 203.0.113.7"))
    result = svc.build_options(investigation())
    option = next(o for o in result["options"] if o["action"] == "block_ip")
    assert option["recommended"] is False
    assert "08_action.json" in option["reason"]
    with pytest.raises(ApprovalRejected, match="cannot be executed"):
        approve(svc, option["option_id"])
    with pytest.raises(ExecutionNotAllowed):
        svc.prepare_action("inc-001", option["option_id"])
    assert gen.requests == []


# ---------- מודל העצירה המלאה ----------
def test_full_stop_requires_model_approval() -> None:
    before = make_service(DEFAULT).build_options(investigation())
    after = make_service(APPROVED_MODEL).build_options(investigation())
    iso = lambda r: next(o for o in r["options"] if (o["action"], o["target"]) == ("isolate", "mgmt-01"))
    assert iso(before)["stops_threat"] == "partial"
    assert "טרם אושרה" in iso(before)["reason"]
    assert iso(after)["stops_threat"] == "full"
    assert all(o["stops_threat"] != "full" for o in before["options"])
    # שאר החישובים לא תלויים באישור הזה
    assert iso(before)["risk"] == iso(after)["risk"]
    assert iso(before)["service_impact"] == iso(after)["service_impact"]


# ---------- AI ----------
def test_ai_valid_advice_applied() -> None:
    svc = make_service(ai=PickAI("reset_credentials", "mgmt-01"))
    result = svc.build_options(investigation())
    assert svc.store.get("inc-001").ai_status == "applied"
    rec = [o for o in result["options"] if o["recommended"]]
    assert len(rec) == 1 and rec[0]["action"] == "reset_credentials"


def test_ai_invalid_advice_falls_back() -> None:
    svc = make_service(ai=PickAI("shutdown", "tc-01"))           # high risk: אסור להמליץ
    result = svc.build_options(investigation())
    assert svc.store.get("inc-001").ai_status.startswith("fallback")
    assert result == make_service().build_options(investigation())


def test_ai_timeout_falls_back_in_bounded_time() -> None:
    release = threading.Event()

    class SlowAI:
        def advise(self, request: dict[str, Any]) -> dict[str, Any]:
            release.wait(timeout=5)
            return {"ranking": [o["option_id"] for o in request["options"]]}

    svc = make_service(ContainPolicy(ai_timeout_sec=0.1), ai=SlowAI())
    started = time.time()
    result = svc.build_options(investigation())
    elapsed = time.time() - started
    release.set()
    assert elapsed < 2
    assert svc.store.get("inc-001").ai_status.startswith("fallback: timeout")
    assert result == make_service().build_options(investigation())


def test_ai_cannot_mutate_request_state() -> None:
    class MutatingAI:
        def advise(self, request: dict[str, Any]) -> dict[str, Any]:
            for o in request["options"]:
                o["risk"] = "low"
            return {"ranking": request["rule_based"]["ranking"],
                    "recommended": request["rule_based"]["recommended"]}

    result = make_service(ai=MutatingAI()).build_options(investigation())
    assert result["options"] == make_service().build_options(investigation())["options"]
