"""NEXUS - מריץ את כל המערכת בחלון אחד.

הרצה מתיקיית הריפו:
    python run_all.py            מפעיל הכל (Ctrl+C עוצר הכל)
    python run_all.py --install  פעם ראשונה: מתקין חבילות ואז מפעיל
    python run_all.py --stop     עוצר שירותים שנשארו פתוחים מהרצה קודמת

כל שורה מודפסת עם שם השירות. שורות של בקשות שהצליחו (200) מוסתרות כדי שהמסך יהיה קריא.
"""
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable
NPM = "npm.cmd" if os.name == "nt" else "npm"

CTRL_ENV = {
    "PARSER_SERVICE_URL": "http://127.0.0.1:8002",
    "DETECT_SERVICE_URL": "http://127.0.0.1:8003",
    "INVESTIGATE_SERVICE_URL": "http://127.0.0.1:8004",
    "CONTAIN_SERVICE_URL": "http://127.0.0.1:8005",
    "RECOVER_SERVICE_URL": "http://127.0.0.1:8006",
    "GENERATOR_SERVICE_URL": "http://127.0.0.1:8001",
}

# שם, פורט, תיקייה, פקודה, משתני סביבה
SERVICES = [
    ("ctrl", 8000, "control", [PY, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"], CTRL_ENV),
    ("parser", 8002, "parser", [PY, "parser.py"], {}),
    ("detect", 8003, "Identification/detection", [PY, "main.py"], {}),
    ("investigate", 8004, "investigation", [PY, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8004"], {}),
    ("contain", 8005, "inhibition/nexus-team2", [PY, "-m", "services.contain"], {}),
    ("recover", 8006, "inhibition/nexus-team2", [PY, "-m", "services.recover"], {}),
    ("frontend", 5173, "frontend", [NPM, "run", "dev"], {}),
]
GEN = ("gen", 8001, "gen", [PY, "gen.py"], {})   # עולה אחרון, אחרי שכל השאר מוכנים
PORTS = [s[1] for s in SERVICES] + [GEN[1]]

COLORS = ["35", "36", "33", "32", "34", "95", "96", "91"]
HIDE = re.compile(r'" (200|201|101) |GET /health')   # בקשות שהצליחו - לא מדפיסים
print_lock = threading.Lock()


def say(name, color, line):
    with print_lock:
        print(f"\033[{color}m{name:>11} |\033[0m {line}", flush=True)


def port_busy(port):
    # בודקים גם IPv4 וגם IPv6: ב-Windows הפרונט (Vite) מאזין לפעמים רק על ::1
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            with socket.socket(family) as s:
                s.settimeout(0.3)
                if s.connect_ex((host, port)) == 0:
                    return True
        except OSError:
            pass
    return False


def stop_ports():
    """עוצר כל תהליך שמאזין לאחד מהפורטים של המערכת."""
    for port in PORTS:
        if not port_busy(port):
            continue
        if os.name == "nt":
            # לא מסתמכים על המילה LISTENING: ב-Windows בעברית היא מתורגמת.
            # שורת האזנה = כתובת מקומית שמסתיימת ב-:port וכתובת מרוחקת 0.0.0.0:0 או [::]:0
            out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, errors="replace").stdout
            out += subprocess.run(["netstat", "-ano", "-p", "TCPv6"], capture_output=True, text=True, errors="replace").stdout
            pids = set()
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[1].endswith(f":{port}") and parts[2] in ("0.0.0.0:0", "[::]:0") and parts[-1].isdigit():
                    pids.add(parts[-1])
            for pid in pids:
                subprocess.run(["taskkill", "/PID", pid, "/T", "/F"], capture_output=True)
        else:
            subprocess.run(["fuser", "-k", f"{port}/tcp"], capture_output=True)
        print(f"stopped port {port}")


def start(service, color):
    name, port, folder, cmd, env = service
    proc = subprocess.Popen(
        cmd, cwd=ROOT / folder,
        env={**os.environ, **env, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8", "FORCE_COLOR": "0"},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        text=True, encoding="utf-8", errors="replace",
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
    )

    def pump():
        for line in proc.stdout:
            line = line.rstrip()
            if line and not HIDE.search(line):
                say(name, color, line)
        say(name, color, f"--- stopped (exit code {proc.wait()})")

    threading.Thread(target=pump, daemon=True).start()
    return proc


def wait_healthy(timeout=40):
    """מחכה שכל השירותים יענו ל-/health (והפרונט לדף הראשי)."""
    end = time.time() + timeout
    pending = {s[0]: s[1] for s in SERVICES}
    while pending and time.time() < end:
        for name, port in list(pending.items()):
            url = f"http://localhost:{port}/" if name == "frontend" else f"http://127.0.0.1:{port}/health"
            try:
                urllib.request.urlopen(url, timeout=1)
                pending.pop(name)
            except Exception:
                pass
        time.sleep(0.5)
    return pending


def kill(proc):
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
    else:
        proc.send_signal(signal.SIGTERM)


def install():
    for folder in ["control", "parser", "Identification/detection", "investigation", "inhibition/nexus-team2", "gen"]:
        print(f"== pip install: {folder}")
        subprocess.run([PY, "-m", "pip", "install", "-q", "-r", str(ROOT / folder / "requirements.txt")])
    print("== npm install: frontend")
    subprocess.run([NPM, "install"], cwd=ROOT / "frontend")


def main():
    if "--stop" in sys.argv:
        stop_ports()
        return
    if "--install" in sys.argv:
        install()

    busy = [p for p in PORTS if port_busy(p)]
    if busy:
        print(f"Ports already in use: {busy}. Stopping the old processes first...")
        stop_ports()
        for _ in range(10):                      # מחכים שהפורטים באמת יתפנו
            busy = [p for p in PORTS if port_busy(p)]
            if not busy:
                break
            time.sleep(0.5)
        if busy:
            print(f"\n!!! Could not free ports {busy}. Close the old windows/terminals (or restart PyCharm) and run again.")
            sys.exit(1)

    procs = [start(s, COLORS[i]) for i, s in enumerate(SERVICES)]
    missing = wait_healthy()
    if missing:
        print(f"\n!!! Not responding: {', '.join(missing)} - look at its lines above for the error.\n")
    procs.append(start(GEN, COLORS[-1]))
    print("\n" + "=" * 60)
    print("  NEXUS is running:  http://localhost:5173")
    print("  The attack starts ~5 seconds after gen.   Ctrl+C = stop all")
    print("=" * 60 + "\n", flush=True)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        for p in procs:
            kill(p)
        print("All stopped.")


if __name__ == "__main__":
    main()
