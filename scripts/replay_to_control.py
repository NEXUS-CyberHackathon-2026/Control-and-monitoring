"""שולח לבקרה (POST /ingest) רשומות מהמחולל בשעון מדומה – מהר יותר מזמן אמת.

    python scripts/replay_to_control.py --minutes 15 --seed 7
    python scripts/replay_to_control.py --minutes 10 --rate 20     # 20 שניות מדומות לכל שנייה אמיתית

שימושי לפיתוח ולבדיקת ה-UI בלי לחכות. הרשומות זהות למה ש-gen.py --send שולח (בלי תוויות).
התוויות נכתבות ל---labels (ברירת מחדל .dev_logs/replay_labels.jsonl) – רק להשוואה, לא נשלחות.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gen"))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--control", default="http://127.0.0.1:8000")
    p.add_argument("--minutes", type=float, default=15)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--rate", type=float, default=0, help="simulated seconds per real second (0 = as fast as possible)")
    p.add_argument("--attack-start-seconds", type=float, default=60)
    p.add_argument("--attack-step-gap-seconds", type=float, default=20)
    p.add_argument("--now", action="store_true", help="simulate starting at the current wall-clock time")
    p.add_argument("--labels", type=Path, default=ROOT / ".dev_logs" / "replay_labels.jsonl")
    args = p.parse_args(argv)

    from generator_config import Settings  # noqa: PLC0415
    from simulator import Simulator  # noqa: PLC0415

    simulator = Simulator(Settings(seed=args.seed, attack_start_seconds=args.attack_start_seconds,
                                   attack_step_gap_seconds=args.attack_step_gap_seconds))
    t0 = datetime.now(timezone.utc).replace(microsecond=0) if args.now else datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
    args.labels.parent.mkdir(parents=True, exist_ok=True)
    sent = failed = 0
    started = time.monotonic()
    with httpx.Client(timeout=30) as client, open(args.labels, "w", encoding="utf-8") as labels:
        for second in range(int(args.minutes * 60)):
            if args.rate:
                delay = second / args.rate - (time.monotonic() - started)
                if delay > 0:
                    time.sleep(delay)
            for labeled in simulator.step(t0 + timedelta(seconds=second)):
                labels.write(json.dumps(labeled.to_label_record(), ensure_ascii=False) + "\n")
                response = client.post(f"{args.control}/ingest", json=labeled.event.to_ingest_record())
                if response.status_code == 200:
                    sent += 1
                else:
                    failed += 1
                    print(f"HTTP {response.status_code}: {response.text[:200]}", file=sys.stderr)
            if second % 60 == 0:
                print(f"t+{second // 60:>3} min  sent={sent} failed={failed}", flush=True)
    print(f"done: sent={sent} failed={failed} in {time.monotonic() - started:.0f}s")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
