"""NEXUS processing service (Parser) — רשומה גולמית → EVENT אחיד ומועשר + אנליטיקה לגרפים.

הרצה:  python parser.py            (פורט 8002, או PARSER_PORT)
דשבורד חי: http://127.0.0.1:8002/dashboard

נקודות קצה:
  GET  /health
  POST /parse                       רשומה אחת (פורמט Control או אירוע dataset מלא) → EVENT
  POST /parse/batch                 רשימת רשומות → {"events": [...], "errors": [...]}
  GET  /analytics/overview          סיכום: ספירות, מצב רכיבים, IP חיצוניים, משתמשים
  GET  /analytics/volume            כמות אירועים לכל דלי זמן לפי קטגוריה/חומרה
  GET  /analytics/security          כישלונות התחברות, חיבורים שנכשלו, בתים לחו"ל... לכל דלי
  GET  /analytics/metrics           אילו מדדים קיימים ולאילו רכיבים
  GET  /analytics/metrics/{metric}  סדרות מדד + פס EWMA + סימון חריגות (?component_id=)
  GET  /analytics/anomalies         חריגות אחרונות (?limit=&component_id=&kind=&min_score=)
  GET  /analytics/heatmap           רכיב × זמן
  GET  /analytics/network           גרף תקשורת (צמתים וקשתות)
  GET  /analytics/charts            הכל בחבילה אחת (לדשבורד)
  POST /analytics/reset             איפוס
"""
from __future__ import annotations

import itertools
import os
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import uvicorn  # noqa: E402
from fastapi import Body, FastAPI, Query  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import HTMLResponse, JSONResponse  # noqa: E402

from processing.analytics import StreamAnalytics  # noqa: E402
from processing.catalog import Catalog  # noqa: E402
from processing.normalize import ParseError, normalize  # noqa: E402

PARSER_PORT = int(os.getenv("PARSER_PORT", "8002"))
BUCKET_SECONDS = int(os.getenv("PARSER_BUCKET_SECONDS", "10"))
DASHBOARD = Path(__file__).resolve().parent / "processing" / "dashboard.html"

catalog = Catalog.default()
analytics = StreamAnalytics(bucket_seconds=BUCKET_SECONDS)
_lock = threading.Lock()            # FastAPI מריץ בקשות במקביל
_counter = itertools.count(1)


def next_event_id() -> str:
    return f"evt-{next(_counter):06d}"


def process(record) -> dict:
    """רשומה אחת → EVENT מועשר, ומעדכן את האנליטיקה."""
    with _lock:
        event = normalize(record, catalog, event_id=next_event_id())
        analytics.ingest(event)
    return event


def _since(minutes: float | None):
    if not minutes or analytics.last_time is None:
        return None
    return analytics.last_time - timedelta(minutes=minutes)


app = FastAPI(title="NEXUS Processing", version="2.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


@app.get("/health")
def health():
    return {"service": "parser", "status": "ok"}


@app.post("/parse")
def parse(record: dict = Body(...)):
    try:
        return process(record)
    except ParseError as error:   # רשומה שבורה לא מפילה את השירות
        return JSONResponse(status_code=400, content={"error": str(error)})


@app.post("/parse/batch")
def parse_batch(records: list = Body(...)):
    events, errors = [], []
    for index, record in enumerate(records):
        try:
            events.append(process(record))
        except ParseError as error:
            errors.append({"index": index, "error": str(error)})
    return {"events": events, "errors": errors}


@app.get("/analytics/overview")
def overview():
    with _lock:
        return analytics.overview()


@app.get("/analytics/volume")
def volume(since_minutes: float | None = None):
    with _lock:
        return analytics.volume(_since(since_minutes))


@app.get("/analytics/security")
def security(since_minutes: float | None = None):
    with _lock:
        return analytics.security(_since(since_minutes))


@app.get("/analytics/metrics")
def metrics_index():
    with _lock:
        return analytics.available_metrics()


@app.get("/analytics/metrics/{metric}")
def metric_series(metric: str, component_id: str | None = None, since_minutes: float | None = None):
    with _lock:
        return analytics.metric_series(metric, component_id, _since(since_minutes))


@app.get("/analytics/anomalies")
def anomalies(limit: int = Query(200, ge=1, le=5000), component_id: str | None = None, kind: str | None = None,
              min_score: float = 0.0):
    with _lock:
        return analytics.recent_anomalies(limit, component_id, kind, min_score)


@app.get("/analytics/heatmap")
def heatmap(resolution_seconds: int = Query(60, ge=1)):
    with _lock:
        return analytics.heatmap(resolution_seconds)


@app.get("/analytics/network")
def network():
    with _lock:
        return analytics.network_graph()


@app.get("/analytics/charts")
def charts(since_minutes: float | None = None):
    with _lock:
        return analytics.charts(_since(since_minutes))


@app.post("/analytics/reset")
def reset():
    with _lock:
        analytics.reset_state()
    return {"status": "reset", "time": datetime.now(timezone.utc).isoformat()}


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    return DASHBOARD.read_text(encoding="utf-8")


if __name__ == "__main__":
    uvicorn.run(app, host=os.getenv("PARSER_HOST", "127.0.0.1"), port=PARSER_PORT, log_level="warning")
