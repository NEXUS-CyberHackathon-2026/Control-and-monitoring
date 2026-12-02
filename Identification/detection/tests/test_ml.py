"""בדיקות לשכבה החישובית: מאפיינים, איחוד (fusion) והמודל המאומן מול נתוני המחולל."""
import sys
from collections import Counter
from pathlib import Path

import pytest

import config
from engine.ml.features import FEATURES, extract
from engine.ml.fusion import fuse
from engine.ml.model import MLClassifier, MLResult

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))


def ev(i, etype, comp, source="city_system", actor=None, **details):
    return {"event_id": f"e{i}", "time": f"2026-12-01T10:{i // 60:02d}:{i % 60:02d}Z", "source": source,
            "component_id": comp, "event_type": etype, "actor": actor, "details": details}


def test_feature_list_is_stable_and_unique():
    assert len(FEATURES) == len(set(FEATURES))


def test_brute_force_then_change_features_and_evidence():
    events = [ev(i, "LOGIN_FAILED", "mgmt-01", user="admin", src_ip="185.220.101.7", method="password")
              for i in range(5)]
    events += [ev(5, "LOGIN", "mgmt-01", user="admin", src_ip="185.220.101.7", method="password"),
               ev(6, "CONFIG_CHANGE", "tc-01", actor="mgmt-01", user="admin", param="green_sec", old=30, new=2)]
    f = extract(events)
    v = f.values
    assert v["max_failed_per_ip"] == 5 and v["failed_external"] == 5
    assert v["success_after_failures"] == 1 and v["success_external_no_mfa"] == 1
    assert v["unsafe_green_change"] == 1 and v["change_by_external_user"] == 1
    assert set(f.events["change_by_external_user"]) == {"e6", "e5"}      # השינוי + ההתחברות שקדמה לו


def test_fault_features_timeouts_not_denials():
    events = [ev(i, "NETWORK", "mgmt-01", src_ip="10.0.0.5", dst_ip="10.2.0.21", dst_port=554, result="timeout",
                 bytes_sent=100) for i in range(4)]
    events.append(ev(9, "STATUS", "cam-01", status="down", stream="none", fps=0, latency_ms=0,
                     error_code="E_NO_SIGNAL", error_count=4))
    v = extract(events).values
    assert v["timeout_ratio"] == 1.0 and v["net_denied_reset"] == 0
    assert v["error_codes"] == 1 and v["min_fps"] == 0 and v["components_with_problems"] == 1


def test_scan_and_lateral_movement_features():
    events = [ev(i, "NETWORK", "cam-01", src_ip="10.2.0.21", dst_ip="10.0.0.5", dst_port=p, result="denied")
              for i, p in enumerate([21, 22, 23, 80, 3389, 5900])]
    events.append(ev(10, "LOGIN", "mgmt-01", user="admin", src_ip="10.2.0.21", method="ssh"))
    v = extract(events, {"10.2.0.21": "cam-01", "10.0.0.5": "mgmt-01"}.get).values
    assert v["max_ports_per_src"] == 6 and v["net_denied_reset"] == 6
    assert v["login_from_component"] == 1 and v["unusual_flows"] == 6


class _Graph:
    def exists(self, c):
        return c in {"mgmt-01", "tc-01", "vms-01", "pk-01", "cam-01", "prio-01"}


def _contract(verdict, conf, comps=(), evidence=()):
    return {"detection_id": "det-1", "verdict": verdict, "confidence": conf, "components": list(comps),
            "evidence": list(evidence), "reason": "rules"}


def _ml(verdict, p, comps=(), evidence=()):
    probs = {"normal": 0.0, "fault": 0.0, "attack": 0.0}
    probs[verdict] = p
    rest = [k for k in probs if k != verdict]
    for k in rest:
        probs[k] = (1 - p) / 2
    return MLResult(verdict, probs, 0.9, [], list(evidence), list(comps))


def test_fusion_agreement_raises_confidence_and_merges_evidence():
    out = fuse(_contract("attack", 0.7, ["mgmt-01"], ["a"]), _ml("attack", 0.8, ["tc-01", "ghost"], ["b"]),
               _Graph(), 0.6)
    assert out["verdict"] == "attack" and out["confidence"] == 0.94
    assert out["components"] == ["mgmt-01", "tc-01"] and out["evidence"] == ["a", "b"]   # רכיב לא קיים מסונן
    assert set(out) == {"detection_id", "verdict", "confidence", "components", "evidence", "reason"}


def test_fusion_confident_model_overrides_rules():
    out = fuse(_contract("fault", 0.6, ["cam-01"], ["x"]), _ml("attack", 0.95, ["cam-01", "mgmt-01"], ["s1", "s2"]),
               _Graph(), 0.6)
    assert out["verdict"] == "attack" and out["evidence"] == ["s1", "s2"] and "המודל הכריע" in out["reason"]


def test_fusion_unsure_model_keeps_rules_but_lowers_confidence():
    out = fuse(_contract("attack", 0.8, ["mgmt-01"], ["a"]), _ml("normal", 0.5), _Graph(), 0.6)
    assert out["verdict"] == "attack" and out["confidence"] < 0.8 and out["evidence"] == ["a"]


def test_fusion_model_says_normal_clears_components():
    out = fuse(_contract("fault", 0.6, ["pk-01"], ["b"]), _ml("normal", 0.9), _Graph(), 0.6)
    assert out["verdict"] == "normal" and out["components"] == [] and out["evidence"] == []


def test_small_window_skips_model(engine):
    if engine.ml is None:
        pytest.skip("no trained model")
    out = engine.analyze("2026-12-01T10:00:00Z", "2026-12-01T10:05:00Z",
                         [ev(1, "HEALTH", "pk-01", status="degraded", battery=5)])
    assert "skipped" in out.report["analysis"]["ml"]


# ===== המודל המאומן מול סימולציה חדשה (seed שלא שימש לאימון) =====

@pytest.fixture(scope="module")
def trained():
    model = MLClassifier.load(config.ML_MODEL_PATH)
    if model is None:
        pytest.skip("no trained model – run tools/train_ml.py")
    return model


@pytest.mark.parametrize("profile,expected", [("attacks_only", "attack"), ("faults_only", "fault"),
                                              ("normal_only", "normal")])
def test_model_on_unseen_simulation(trained, engine, profile, expected):
    from ml_dataset import simulate, windows
    parsed, labels = simulate(seed=777, minutes=25, profile=profile)
    ws = [w for w in windows(parsed, labels, engine.graph, engine.rules.section("policy"), step_seconds=30)
          if w.label == expected]
    assert ws, "simulation produced no windows of the expected label"
    got = Counter(trained.predict(w.events, engine.graph.component_by_ip).verdict for w in ws)
    assert got[expected] / len(ws) >= 0.85, got


def test_api_analysis_exposes_model_output(trained, engine):
    from ml_dataset import simulate, windows
    parsed, labels = simulate(seed=778, minutes=12, profile="attacks_only")
    w = [w for w in windows(parsed, labels, engine.graph, engine.rules.section("policy"), 30)
         if w.label == "attack"][-1]
    out = engine.analyze(w.start.isoformat(), w.end.isoformat(), w.raw)
    ml = out.report["analysis"]["ml"]
    assert set(ml["probabilities"]) == {"normal", "fault", "attack"} and 0 <= ml["anomaly_score"] <= 1
    window_ids = {e["event_id"] for e in w.raw}
    assert set(out.contract["evidence"]) <= window_ids
    assert all(engine.graph.exists(c) for c in out.contract["components"])
