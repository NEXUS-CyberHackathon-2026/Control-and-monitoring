"""תיקוני אינטגרציה: תשובת שירות המחקר עם שדות נוספים, ובקשת התאוששות לתקלה."""
from tests.test_orchestration import FakeInvestigator, build_test_client
from tests.test_history_grouping import record


class RealShapeInvestigator(FakeInvestigator):
    """בדיוק המבנה ששירות investigation מחזיר (InvestigationReport) – כולל entry_point=None."""

    async def investigate(self, incident):
        base = await super().investigate(incident)
        return {**base, "entry_point": None, "confidence": 0.45,
                "at_risk_components": ["prio-01"], "at_risk_services": ["emergency_priority"],
                "critical_services": ["emergency_priority"],
                "emergency_impact": {"status": "at_risk", "component_id": "prio-01", "priority": "critical",
                                     "reason": "depends on tc-01", "fallback": "manual_from_dispatch"},
                "available_fallbacks": {"tc-01": "local_fixed_plan"},
                "dependency_impact": [{"component_id": "prio-01", "dependency_path": ["tc-01", "prio-01"],
                                       "status": "at_risk"}],
                "evidence": ["evt-001"], "limitations": ["entry point could not be determined"]}


class RecordingContainment:
    def __init__(self):
        self.inputs = []

    async def recommend(self, investigation):
        self.inputs.append(investigation)
        return {"incident_id": investigation.incident_id, "options": []}


def test_investigation_extra_fields_are_kept_and_containment_gets_an_entry_point():
    client, services = build_test_client("attack")
    services.investigate = RealShapeInvestigator()
    services.contain = RecordingContainment()
    client.app.state.orchestration.clients = services
    with client:
        assert client.post("/ingest", json=record(0)).status_code == 200
        incident = client.get("/incidents/inc-000001").json()
    assert incident["status"] == "containing"
    investigation = incident["investigation"]
    assert investigation["entry_point"] is None                         # נשמר בדיוק כמו שהמחקר החזיר
    assert investigation["confidence"] == 0.45 and investigation["limitations"]
    assert investigation["emergency_impact"]["fallback"] == "manual_from_dispatch"
    assert services.contain.inputs[0].entry_point == "tc-01"            # הבלימה קיבלה רכיב חלופי
    assert incident["containment_entry_point_fallback"] == "tc-01"


class StrictRecovery:
    """מחקה את שירות ההתאוששות: דורש מחקר מלא עם רכיבים מוכרים."""

    def __init__(self):
        self.requests = []

    async def assess(self, request):
        self.requests.append(request)
        inv = request.investigation
        assert inv["incident_id"] == request.incident_id and inv["entry_point"] in {"mgmt-01", "tc-01"}
        assert inv["affected_components"] and inv["attack_type"] == "technical_fault"
        return {"incident_id": request.incident_id, "overall": "resolved", "progress_pct": 100, "services": []}


def test_fault_recovery_gets_minimal_investigation_from_detection():
    client, services = build_test_client("fault")
    services.recover = StrictRecovery()
    client.app.state.orchestration.clients = services
    with client:
        assert client.post("/ingest", json=record(0)).status_code == 200
        incident = client.get("/incidents/inc-000001").json()
    sent = services.recover.requests[0].investigation
    assert sent["affected_components"] == ["mgmt-01", "tc-01"]
    assert set(sent["affected_services"]) == {"traffic_flow"} and sent["timeline"][0]["event_id"] == "evt-001"
    assert incident["status"] == "resolved" and incident["recovery_context"]["attack_type"] == "technical_fault"
    assert incident["investigation"] is None                             # תקלה לא "נחקרה" – לא מתחזים
