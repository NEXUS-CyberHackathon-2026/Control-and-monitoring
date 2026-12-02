"""הרצת ה-Generator שלנו (gen/gen.py) בשעון מדומה – בלי שרתים ובלי לחכות בזמן אמת.

שתי פקודות (מתוך תיקיית detection):

  python -m tools.gen_replay windows normal_windows.json [--minutes 120] [--seed 1]
      פעילות רגילה בלבד → חלונות של 5 דקות, לבניית baseline:
      python -m services.baseline_manager learn normal_windows.json data/baseline_data.json

  python -m tools.gen_replay eval [--minutes 12] [--seed 1] [-v]
      התרחיש המלא (רגיל + תקלות + תקיפה ב-10:05) → חלון של 5 דקות כל 5 שניות, כמו הבקרה,
      והשוואת ה-verdict לתווית של gen (מה שנכתב ל-labels.jsonl).

ה-parse כאן הוא תחליף מינימלי ל-Parser האמיתי (key=value → details), רק לבדיקה.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

DETECTION_DIR = Path(__file__).resolve().parents[1]
GEN_DIR = DETECTION_DIR.parents[1] / "gen"
T0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)   # 10:00 בתרחיש הדמו
WINDOW = timedelta(minutes=5)
# מיקום בדיווח חיצוני → רכיב (מה שה-Parser אמור לעשות)
PLACES = {"הרצל": "tc-01", "צומת הרצל": "tc-01"}


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Replay:
    """מריץ את ה-Simulator של gen בשעון מדומה: tick אחד = שנייה אחת."""

    def __init__(self, seed: int, only_normal: bool = False):
        sys.path.insert(0, str(GEN_DIR))
        from generator_config import Settings  # noqa: PLC0415 – נטען רק כשצריך
        from simulator import Simulator  # noqa: PLC0415

        settings = Settings(seed=seed)
        if only_normal:   # בלי תקיפות ותקלות (תרחישים "חשודים אבל תקינים" נשארים – הם normal)
            settings = Settings(seed=seed, demo_scenario=False, attack_scenario_probability=0,
                                fault_scenario_probability=0)
        self.simulator = Simulator(settings)
        self._next_id = 0

    def tick(self, second: int) -> list[tuple[dict, str]]:
        """רשומות ה-RAW (כפי שנשלחות לבקרה) של שנייה אחת, כל אחת עם התווית שלה."""
        events = self.simulator.step(T0 + timedelta(seconds=second))
        return [(labeled.event.to_ingest_record(), labeled.label) for labeled in events]

    def parse(self, rec: dict) -> dict:
        self._next_id += 1
        eid = f"evt-{self._next_id:06d}"
        src, raw = rec["source"], rec["raw"]
        if src == "city_system":
            ts, comp, etype, *kv = raw.split()
            details = {k: _num(v) for k, v in (p.split("=", 1) for p in kv)}
            actor = details.pop("actor", None)
            return dict(event_id=eid, time=ts, source=src, component_id=comp, event_type=etype,
                        actor=actor, details=details)
        if src == "police":
            return dict(event_id=eid, time=raw["report_time"], source=src,
                        component_id=PLACES.get(raw["location"]), event_type="POLICE_REPORT", actor=None,
                        details={"location": raw["location"], "text": raw["text"]})
        if src == "mda":
            return dict(event_id=eid, time=rec["received_at"], source=src, component_id=raw["intersection"],
                        event_type="PRIORITY_REQUEST", actor=None,
                        details={k: v for k, v in raw.items() if k != "intersection"})
        return dict(event_id=eid, time=rec["received_at"], source=src, component_id=PLACES.get(raw.get("street")),
                    event_type="TRAFFIC_ALERT", actor=None, details=dict(raw))


def _num(value: str):
    for cast in (int, float):
        try:
            return cast(value)
        except ValueError:
            pass
    return value


def _window(events: list[dict], end: datetime) -> list[dict]:
    lo, hi = iso(end - WINDOW), iso(end)
    return [e for e in events if lo <= e["time"] <= hi]


def cmd_windows(args) -> int:
    replay = Replay(args.seed, only_normal=True)
    events = []
    for second in range(args.minutes * 60):
        events += [replay.parse(rec) for rec, _ in replay.tick(second)]
    windows = []
    end = T0 + WINDOW
    while end <= T0 + timedelta(minutes=args.minutes):
        windows.append({"window_start": iso(end - WINDOW), "window_end": iso(end), "events": _window(events, end)})
        end += timedelta(minutes=1)
    Path(args.out).write_text(json.dumps(windows, ensure_ascii=False), encoding="utf-8")
    print(f"{len(windows)} windows, {len(events)} events → {args.out}")
    return 0


def cmd_eval(args) -> int:
    sys.path.insert(0, str(DETECTION_DIR))
    from engine.detection_engine import DetectionEngine  # noqa: PLC0415

    engine = DetectionEngine.from_config()
    replay = Replay(args.seed)
    events, labels = [], {}
    tally: Counter = Counter()
    last = None
    for second in range(args.minutes * 60):
        for rec, lab in replay.tick(second):
            ev = replay.parse(rec)
            events.append(ev)
            labels[ev["event_id"]] = lab
        if second % 5:
            continue
        end = T0 + timedelta(seconds=second)
        win = _window(events, end)
        c = engine.analyze(iso(end - WINDOW), iso(end), win).contract
        present = {labels[e["event_id"]] for e in win}
        expected = "attack" if "attack" in present else "fault" if "fault" in present else "normal"
        tally[(expected, c["verdict"])] += 1
        sig = (expected, c["verdict"], tuple(sorted(c["components"])))
        if args.verbose or sig != last:
            ev_labels = dict(Counter(labels[i] for i in c["evidence"]))
            print(f"{end:%H:%M:%S} expected={expected:6} got={c['verdict']:6} conf={c['confidence']:.2f} "
                  f"components={c['components']} evidence_labels={ev_labels}")
            if args.verbose:
                print(f"         reason: {c['reason']}")
            last = sig
    print("\n(expected, got): windows")
    for key, n in sorted(tally.items()):
        print(f"  {key}: {n}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("windows")
    w.add_argument("out")
    w.add_argument("--minutes", type=int, default=120)
    w.add_argument("--seed", type=int, default=1)
    e = sub.add_parser("eval")
    e.add_argument("--minutes", type=int, default=12)
    e.add_argument("--seed", type=int, default=1)
    e.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    return cmd_windows(args) if args.cmd == "windows" else cmd_eval(args)


if __name__ == "__main__":
    sys.exit(main())
