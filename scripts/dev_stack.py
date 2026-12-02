"""מפעיל את כל המיקרו-סרוויסים של NEXUS מקומית, עם פורטים שלא מתנגשים. Ctrl+C עוצר הכל.

    python scripts/dev_stack.py            # כל השירותים
    python scripts/dev_stack.py --gen      # + המחולל ששולח לבקרה (תקיפת דמו אחרי 30 שניות)

פורטים: control 8000 · gen 8001 · parser 8002 · detect 8003 · investigate 8004 · contain 8005 · recover 8006
(investigation מוגדר כברירת מחדל ל-8003 כמו detect, ולכן כאן הוא רץ על 8004 – בלי לשנות את הקוד שלו.)
הבלימה רצה עם GEN_DRY_RUN=1: גם פעולה מאושרת לא נשלחת למחולל.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
INHIBITION = ROOT / "inhibition" / "nexus-team2"

SERVICES = [
    ("parser", ROOT / "parser", [PY, "parser.py"], {"PARSER_PORT": "8002"}),
    ("detect", ROOT / "Identification" / "detection", [PY, "main.py"], {"DETECT_PORT": "8003"}),
    ("investigate", ROOT / "investigation",
     [PY, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8004"], {}),
    ("contain", INHIBITION, [PY, "-m", "services.contain"], {"PORT": "8005", "GEN_DRY_RUN": "1"}),
    ("recover", INHIBITION, [PY, "-m", "services.recover"], {"PORT": "8006"}),
    ("control", ROOT / "control",
     [PY, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"],
     {"PARSER_SERVICE_URL": "http://127.0.0.1:8002", "DETECT_SERVICE_URL": "http://127.0.0.1:8003",
      "INVESTIGATE_SERVICE_URL": "http://127.0.0.1:8004", "CONTAIN_SERVICE_URL": "http://127.0.0.1:8005",
      "RECOVER_SERVICE_URL": "http://127.0.0.1:8006", "GENERATOR_SERVICE_URL": "http://127.0.0.1:8001",
      "SERVICE_TIMEOUT_SECONDS": "15"}),
]
GENERATOR = ("gen", ROOT / "gen", [PY, "gen.py", "--send", "--attack-start-seconds", "30",
                                   "--attack-step-gap-seconds", "15"], {})


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--gen", action="store_true", help="also start the generator (sends to control)")
    parser.add_argument("--logs", type=Path, default=ROOT / ".dev_logs")
    args = parser.parse_args(argv)
    args.logs.mkdir(exist_ok=True)
    processes = []
    for name, cwd, command, env in SERVICES + ([GENERATOR] if args.gen else []):
        log = open(args.logs / f"{name}.log", "w", encoding="utf-8")
        processes.append((name, subprocess.Popen(command, cwd=cwd, env={**os.environ, **env},
                                                 stdout=log, stderr=subprocess.STDOUT)))
        print(f"started {name:<12} (log: {args.logs / (name + '.log')})")
        time.sleep(1.5 if name != "control" else 0.5)
    print("all started – Ctrl+C to stop")
    try:
        while True:
            for name, process in processes:
                if process.poll() is not None:
                    print(f"!! {name} exited with code {process.returncode} – see its log")
                    processes.remove((name, process))
            time.sleep(2)
    except KeyboardInterrupt:
        pass
    finally:
        for _, process in processes:
            process.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
