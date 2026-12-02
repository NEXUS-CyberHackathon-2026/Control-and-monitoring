"""עיבוד offline של dataset מהמחולל → קבצים מוכנים לגרפים ולחיפוש אנומליות.

שימוש:
    # dataset קיים (events.jsonl, ואם יש – labels.jsonl לצידו)
    python process_dataset.py ../gen/out/events.jsonl --out report

    # או להריץ את המחולל ישירות (שעון מדומה) למשך X דקות
    python process_dataset.py --simulate 60 --seed 7 --out report

פלט בתיקייה:
    events.jsonl     כל האירועים אחרי נרמול והעשרה
    events.csv       טבלה שטוחה (כל metric בעמודה) – לפתיחה ב-Excel / pandas
    charts.json      כל הסדרות לגרפים (volume, security, metrics, heatmap, network, anomalies)
    anomalies.csv    כל החריגות שזוהו, ואם יש תוויות – גם התווית האמיתית של האירוע
    dashboard.html   דשבורד אינטראקטיבי עם הנתונים מוטמעים (פותחים בדפדפן, בלי שרת)
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from processing.analytics import StreamAnalytics  # noqa: E402
from processing.catalog import ROOT_DIR, Catalog  # noqa: E402
from processing.normalize import ParseError, normalize  # noqa: E402

BASE_COLUMNS = ["event_id", "generator_event_id", "time", "received_at", "ingest_delay_sec", "source",
                "component_id", "component_type", "zone", "event_type", "category", "severity", "severity_level",
                "actor", "label", "scenario", "tags"]


def read_records(path: Path):
    text = path.read_text(encoding="utf-8").strip()
    if text.startswith("["):
        yield from json.loads(text)
        return
    for line in text.splitlines():
        if line.strip():
            yield json.loads(line)


def read_labels(path: Path | None) -> dict:
    if not path or not path.exists():
        return {}
    labels = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            row = json.loads(line)
            labels[row["event_id"]] = row
    return labels


def simulate(minutes: float, seed: int, start: str):
    """מריץ את המחולל בשעון מדומה. מחזיר (רשומות dataset, תוויות)."""
    sys.path.insert(0, str(ROOT_DIR / "gen"))
    from generator_config import Settings  # noqa: PLC0415
    from simulator import Simulator  # noqa: PLC0415

    simulator = Simulator(Settings(seed=seed))
    t0 = datetime.fromisoformat(start.replace("Z", "+00:00"))
    records, labels = [], {}
    for second in range(int(minutes * 60)):
        for labeled in simulator.step(t0 + timedelta(seconds=second)):
            records.append(labeled.event.to_dict())
            labels[labeled.event.event_id] = labeled.to_label_record()
    return records, labels


def embed_dashboard(charts: dict) -> str:
    html = (HERE / "processing" / "dashboard.html").read_text(encoding="utf-8")
    payload = json.dumps(charts, ensure_ascii=False).replace("</", "<\\/")
    return html.replace("/*__NEXUS_DATA__*/null", payload, 1)


def run(records, labels: dict, out: Path, bucket_seconds: int) -> dict:
    catalog = Catalog.default()
    analytics = StreamAnalytics(bucket_seconds=bucket_seconds, max_buckets=10**6, max_points=10**6,
                                max_anomalies=10**6)
    out.mkdir(parents=True, exist_ok=True)
    events, errors = [], 0
    records = sorted(records, key=lambda r: str(r.get("timestamp") or r.get("received_at") or ""))
    for record in records:
        try:
            event = normalize(record, catalog)
        except ParseError as error:
            errors += 1
            print("skip:", error, file=sys.stderr)
            continue
        label_row = labels.get(event["generator_event_id"]) or {}
        analytics.ingest(event, label=label_row.get("label"))
        event["label"], event["scenario"] = label_row.get("label"), label_row.get("scenario")
        events.append(event)

    metric_names = sorted({k for e in events for k in e["metrics"]})
    with open(out / "events.jsonl", "w", encoding="utf-8") as fh:
        for event in events:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
    with open(out / "events.csv", "w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(BASE_COLUMNS + [f"m_{m}" for m in metric_names])
        for e in events:
            writer.writerow([e.get(c) if c != "tags" else "|".join(e["tags"]) for c in BASE_COLUMNS]
                            + [e["metrics"].get(m) for m in metric_names])

    by_event = {e["event_id"]: e for e in events}
    anomalies = list(analytics.anomalies)
    with open(out / "anomalies.csv", "w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["time", "kind", "metric", "component_id", "score", "z", "value", "expected", "event_id",
                         "label", "scenario", "message"])
        for a in anomalies:
            e = by_event.get(a["event_id"]) or {}
            writer.writerow([a["time"], a["kind"], a["metric"], a["component_id"], a["score"], a["z"], a["value"],
                             a["expected"], a["event_id"], e.get("label"), e.get("scenario"), a["message"]])

    charts = analytics.charts()
    (out / "charts.json").write_text(json.dumps(charts, ensure_ascii=False), encoding="utf-8")
    (out / "dashboard.html").write_text(embed_dashboard(charts), encoding="utf-8")

    summary = {"events": len(events), "parse_errors": errors, "anomalies": len(anomalies),
               "anomalies_by_kind": dict(Counter(a["kind"] for a in anomalies))}
    if labels:   # כמה מהחריגות שזוהו נופלות על אירועי תקיפה/תקלה אמיתיים
        flagged = Counter((by_event.get(a["event_id"]) or {}).get("label") for a in anomalies if a["event_id"])
        summary["anomalies_on_label"] = {str(k): v for k, v in flagged.items()}
        summary["events_by_label"] = dict(Counter(e["label"] for e in events))
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("events", nargs="?", type=Path, help="events.jsonl / JSON list (dataset or Control records)")
    p.add_argument("--labels", type=Path, help="labels.jsonl (default: next to the events file)")
    p.add_argument("--simulate", type=float, metavar="MINUTES", help="run the generator instead of reading a file")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--start", default="2026-12-01T10:00:00Z")
    p.add_argument("--bucket-seconds", type=int, default=10)
    p.add_argument("--out", type=Path, default=Path("report"))
    args = p.parse_args(argv)

    if args.simulate:
        records, labels = simulate(args.simulate, args.seed, args.start)
    elif args.events:
        records = list(read_records(args.events))
        labels = read_labels(args.labels or args.events.with_name("labels.jsonl"))
    else:
        p.error("give an events file or --simulate MINUTES")
    summary = run(records, labels, args.out, args.bucket_seconds)
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"→ open {args.out / 'dashboard.html'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
