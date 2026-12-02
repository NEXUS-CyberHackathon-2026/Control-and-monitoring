"""NEXUS gen — מחולל נתונים לבדיקת אלגוריתם הזיהוי (normal / fault / attack).

הרצה חיה (כמו קודם – שרת על פורט 8001 + לולאת לוגים):
    python gen.py                      # מדפיס למסך
    python gen.py --send               # שולח לבקרה (POST /ingest)
יצירת dataset סופי (שעון מדומה, בלי המתנה ובלי שרת):
    python gen.py --dataset out --events 100000 --seed 7
כל האפשרויות: python gen.py --help

מבנה הקבצים:
    generator_config.py   הגדרות וקבועים
    event_models.py       מבנה האירוע, תוויות, תרחיש
    city_state.py         מצב העיר המדומה
    event_generators.py   אירועים בודדים + פעילות רקע רגילה
    attack_scenarios.py / fault_scenarios.py / ambiguous_scenarios.py   תרחישים
    simulator.py          לולאת הסימולציה
    communication.py      שליחה / הדפסה / כתיבה + קובץ תוויות
    mitigation.py         פעולות בלימה (/gen/action)
"""
import argparse
import sys
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import uvicorn
from fastapi import FastAPI

from communication import EventPublisher
from generator_config import Settings
from mitigation import apply_action
from simulator import Simulator

DEFAULT_DATASET_START = "2026-12-01T10:00:00Z"   # 10:00 בתרחיש ה-PDF

settings = Settings()
simulator = Simulator(settings)


# לא מקבלת פרמטרים.
# הלולאה החיה: כל tick יוצרת אירועים בשעון האמיתי ומפרסמת אותם, עד max_events (אם הוגדר). לא מחזירה ערך.
def run_live_loop():
    publisher = EventPublisher(settings)
    produced, announced_scenarios = 0, set()
    while settings.max_events is None or produced < settings.max_events:
        events = simulator.step(datetime.now(timezone.utc))
        for active in simulator.active_scenarios:   # כמו "--- attack step" בגרסה הקודמת: מה התחיל עכשיו
            if active.name not in announced_scenarios:
                announced_scenarios.add(active.name)
                print(f"--- scenario started: {active.name}", file=sys.stderr)
        if settings.max_events is not None:
            events = events[:settings.max_events - produced]
        for labeled_event in events:
            publisher.publish(labeled_event)
        produced += len(events)
        time.sleep(settings.tick_seconds)
    publisher.close()
    print(f"--- generated {produced} events, stopping the loop (server still running)", file=sys.stderr)


# ===== שרת =====

# מקבלת את אפליקציית FastAPI.
# מפעילה את לולאת הלוגים ברקע כשהשרת עולה. לא מחזירה ערך.
@asynccontextmanager
async def lifespan(application):
    threading.Thread(target=run_live_loop, daemon=True).start()
    yield


app = FastAPI(lifespan=lifespan)


# לא מקבלת פרמטרים.
# מחזירה שהשירות חי.
@app.get("/health")
def health():
    return {"service": "gen", "status": "ok"}


# מקבלת פעולת בלימה מהבקרה (action_id, action, target, ...).
# מחילה אותה על העיר המדומה. מחזירה האם בוצעה ומה הסטטוס החדש של הרכיב.
@app.post("/gen/action")
def gen_action(action_request: dict):
    target = action_request.get("target")
    with simulator.lock:
        applied = target in simulator.city.containment_status and \
            apply_action(simulator.city, action_request.get("action"), target)
        new_status = simulator.city.containment_status.get(target)
    print(f"--- action: {action_request.get('action')} {target} applied={applied} → {new_status}", file=sys.stderr)
    return {"action_id": action_request.get("action_id"), "applied": applied, "target": target,
            "new_status": new_status}


# ===== יצירת dataset =====

# מקבלת תיקיית יעד, מספר אירועים וזמן התחלה.
# יוצרת events.jsonl (במבנה האחיד, בלי תוויות) ו-labels.jsonl בתיקייה. מחזירה כמה אירועים נכתבו.
def generate_dataset(output_dir, event_count, start_time):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    settings.labels_file = output_dir / "labels.jsonl"
    publisher = EventPublisher(settings, events_file=output_dir / "events.jsonl")
    written = 0
    for labeled_event in simulator.generate(start_time, event_count):
        publisher.publish(labeled_event)
        written += 1
    publisher.close()
    return written


# ===== שורת פקודה =====

# מקבלת רשימת ארגומנטים (או None = sys.argv).
# מחזירה את הארגומנטים אחרי פענוח, עם ברירות המחדל מ-Settings.
def parse_arguments(argv=None):
    defaults = Settings()
    parser = argparse.ArgumentParser(description="NEXUS data generator")
    parser.add_argument("--send", action="store_true", default=defaults.send, help="send events to control")
    parser.add_argument("--control-url", default=defaults.control_url)
    parser.add_argument("--port", type=int, default=defaults.port)
    parser.add_argument("--tick-seconds", type=float, default=defaults.tick_seconds)
    parser.add_argument("--seed", type=int, default=defaults.seed)
    parser.add_argument("--events", type=int, default=defaults.max_events,
                        help="stop after this many events (required with --dataset)")
    parser.add_argument("--max-scenarios", type=int, default=defaults.max_scenarios)
    parser.add_argument("--normal-activity-scale", type=float, default=defaults.normal_activity_scale)
    parser.add_argument("--attack-probability", type=float, default=defaults.attack_scenario_probability)
    parser.add_argument("--fault-probability", type=float, default=defaults.fault_scenario_probability)
    parser.add_argument("--ambiguous-probability", type=float, default=defaults.ambiguous_scenario_probability)
    parser.add_argument("--no-demo", action="store_true", help="skip the scripted PDF demo scenario")
    parser.add_argument("--attack-start-seconds", type=float, default=defaults.attack_start_seconds)
    parser.add_argument("--attack-step-gap-seconds", type=float, default=defaults.attack_step_gap_seconds)
    parser.add_argument("--dataset", metavar="DIR", help="write a finite dataset to DIR instead of running live")
    parser.add_argument("--start-time", default=DEFAULT_DATASET_START, help="simulated start time for --dataset")
    arguments = parser.parse_args(argv)
    if arguments.dataset and arguments.events is None:
        parser.error("--dataset requires --events")
    return arguments


# מקבלת ארגומנטים מפוענחים.
# מחזירה Settings לפיהם.
def settings_from_arguments(arguments):
    return Settings(send=arguments.send, control_url=arguments.control_url, port=arguments.port,
                    tick_seconds=arguments.tick_seconds, seed=arguments.seed, max_events=arguments.events,
                    max_scenarios=arguments.max_scenarios, normal_activity_scale=arguments.normal_activity_scale,
                    attack_scenario_probability=arguments.attack_probability,
                    fault_scenario_probability=arguments.fault_probability,
                    ambiguous_scenario_probability=arguments.ambiguous_probability,
                    demo_scenario=not arguments.no_demo, attack_start_seconds=arguments.attack_start_seconds,
                    attack_step_gap_seconds=arguments.attack_step_gap_seconds)


# מקבלת רשימת ארגומנטים (או None = sys.argv).
# מריצה dataset סופי או את השרת החי. לא מחזירה ערך.
def main(argv=None):
    global settings, simulator
    arguments = parse_arguments(argv)
    settings = settings_from_arguments(arguments)
    simulator = Simulator(settings)
    if arguments.dataset:
        start_time = datetime.fromisoformat(arguments.start_time.replace("Z", "+00:00"))
        written = generate_dataset(arguments.dataset, arguments.events, start_time)
        print(f"wrote {written} events to {Path(arguments.dataset) / 'events.jsonl'} "
              f"and labels to {settings.labels_file}")
        return
    uvicorn.run(app, host="127.0.0.1", port=settings.port, log_level="warning")


if __name__ == "__main__":
    main()
