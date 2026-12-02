"""אימון והערכה של המודל החישובי (Random Forest + Isolation Forest) על נתוני המחולל.

הרצה (מתוך תיקיית detection):
    python tools/train_ml.py                       # אימון + הערכה + שמירה ל-models/nexus_ml.joblib
    python tools/train_ml.py --minutes 60 --quick  # מהיר, לבדיקה

הפיצול לאימון/בדיקה הוא לפי seed (סימולציות שונות לגמרי), כדי שהמודל לא "יזכור" חלונות חופפים.
בסוף מודפסת השוואה על נתוני הבדיקה: חוקים בלבד / מודל בלבד / היברידי (מה שהשירות מריץ בפועל).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ml_dataset import DETECTION_DIR, windows, simulate  # noqa: E402

import numpy as np  # noqa: E402
import joblib  # noqa: E402
from sklearn.ensemble import IsolationForest, RandomForestClassifier  # noqa: E402

import config  # noqa: E402
from engine.detection_engine import DetectionEngine  # noqa: E402
from engine.ml.features import FEATURES, extract  # noqa: E402
from engine.ml.model import CLASSES, MLClassifier  # noqa: E402

TRAIN_RUNS = [(seed, profile) for seed in (1, 2, 3, 4) for profile in ("default", "sparse")] + \
             [(5, "normal_only"), (6, "normal_only"), (7, "faults_only"), (8, "faults_only"),
              (9, "attacks_only"), (10, "attacks_only")]
TEST_RUNS = [(101, "default"), (102, "sparse"), (103, "faults_only"), (104, "attacks_only"), (105, "normal_only")]


def build(runs, minutes, engine, step):
    rows = []
    for seed, profile in runs:
        t = time.time()
        parsed, labels = simulate(seed, minutes, profile)
        ws = windows(parsed, labels, engine.graph, engine.rules.section("policy"), step)
        rows += ws
        print(f"  seed={seed:<4} {profile:<13} events={len(parsed):<6} windows={len(ws):<5} "
              f"labels={dict(Counter(w.label for w in ws))}  ({time.time() - t:.1f}s)")
    return rows


def matrix(pairs) -> dict:
    tally = Counter(pairs)
    out = {"confusion": {f"{e}->{g}": tally[(e, g)] for e in CLASSES for g in CLASSES if tally[(e, g)]}}
    total = sum(tally.values())
    out["accuracy"] = round(sum(tally[(c, c)] for c in CLASSES) / max(total, 1), 4)
    for c in CLASSES:
        tp = tally[(c, c)]
        predicted = sum(tally[(e, c)] for e in CLASSES)
        actual = sum(tally[(c, g)] for g in CLASSES)
        precision, recall = tp / predicted if predicted else 0.0, tp / actual if actual else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        out[c] = {"precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3), "n": actual}
    out["macro_f1"] = round(sum(out[c]["f1"] for c in CLASSES) / 3, 4)
    return out


def show(name, m):
    print(f"\n== {name}: accuracy={m['accuracy']:.3f} macro-F1={m['macro_f1']:.3f}")
    for c in CLASSES:
        print(f"   {c:<7} precision={m[c]['precision']:.3f} recall={m[c]['recall']:.3f} f1={m[c]['f1']:.3f} n={m[c]['n']}")
    print("   confusion (expected->got):", m["confusion"])


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--minutes", type=float, default=120, help="minutes simulated per run")
    p.add_argument("--step", type=int, default=10, help="seconds between consecutive windows")
    p.add_argument("--quick", action="store_true", help="fewer runs (smoke test)")
    p.add_argument("--rules-every", type=int, default=3, help="evaluate the rule engine on every Nth test window")
    p.add_argument("--out", type=Path, default=config.ML_MODEL_PATH)
    args = p.parse_args(argv)

    engine = DetectionEngine.from_config(use_ml=False)
    by_ip = engine.graph.component_by_ip
    train_runs, test_runs = (TRAIN_RUNS[:4], TEST_RUNS[:2]) if args.quick else (TRAIN_RUNS, TEST_RUNS)

    print("building training windows…")
    train = build(train_runs, args.minutes, engine, args.step)
    print("building test windows…")
    test = build(test_runs, args.minutes, engine, args.step)

    X = np.array([extract(w.events, by_ip).vector() for w in train])
    y = np.array([w.label for w in train])
    normal_X = X[y == "normal"]

    print(f"\ntraining on {len(X)} windows × {len(FEATURES)} features …")
    forest = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced_subsample",
                                    n_jobs=-1, random_state=0)
    forest.fit(X, y)
    iso = IsolationForest(n_estimators=300, contamination="auto", random_state=0).fit(normal_X)
    std = normal_X.std(axis=0)
    # רצפה לסטיית התקן: מאפיין שתמיד 0 בשגרה (למשל הסלמת הרשאות) – כל הופעה שלו = z גבוה
    std = np.where(std < 0.25, 0.25, std)
    bundle = {
        "features": FEATURES, "random_forest": forest, "isolation_forest": iso,
        "normal_mean": normal_X.mean(axis=0).tolist(), "normal_std": std.tolist(),
        "normal_iso_scores": sorted(iso.score_samples(normal_X).tolist()),
        "meta": {"trained_windows": int(len(X)), "labels": dict(Counter(y.tolist())),
                 "train_runs": train_runs, "minutes_per_run": args.minutes, "window_step_seconds": args.step,
                 "algorithms": ["RandomForestClassifier(300, balanced_subsample)", "IsolationForest(300)"]},
    }

    # --- הערכה על seeds שלא נראו באימון ---
    model = MLClassifier(bundle)
    hybrid = DetectionEngine.from_config(use_ml=False)
    hybrid.ml = model
    ml_pairs, rule_pairs, hybrid_pairs, iso_scores = [], [], [], {c: [] for c in CLASSES}
    for i, w in enumerate(test):
        result = model.predict(w.events, by_ip)
        ml_pairs.append((w.label, result.verdict))
        iso_scores[w.label].append(result.anomaly_score)
        if i % args.rules_every == 0:
            start, end = w.start.isoformat(), w.end.isoformat()
            rules = engine.analyze(start, end, w.raw).contract["verdict"]
            fused = hybrid.analyze(start, end, w.raw).contract["verdict"]
            rule_pairs.append((w.label, rules))
            hybrid_pairs.append((w.label, fused))
    report = {"ml_only": matrix(ml_pairs), "rules_only": matrix(rule_pairs), "hybrid": matrix(hybrid_pairs),
              "isolation_forest_mean_anomaly": {c: round(float(np.mean(s)), 3) if s else None
                                                for c, s in iso_scores.items()},
              "test_runs": test_runs, "test_windows": len(test)}
    show("Rule engine only (existing)", report["rules_only"])
    show("Random Forest only", report["ml_only"])
    show("Hybrid (rules + ML) — what /detect runs", report["hybrid"])
    print("\nIsolation Forest mean anomaly score by true label:", report["isolation_forest_mean_anomaly"])
    importance = sorted(zip(FEATURES, forest.feature_importances_), key=lambda kv: -kv[1])[:15]
    print("top features:", ", ".join(f"{n}={v:.3f}" for n, v in importance))

    bundle["meta"]["evaluation"] = report
    bundle["meta"]["top_features"] = [[n, round(float(v), 4)] for n, v in importance]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, args.out, compress=3)
    args.out.with_suffix(".metrics.json").write_text(json.dumps(bundle["meta"], ensure_ascii=False, indent=2),
                                                     encoding="utf-8")
    print(f"\nsaved → {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
