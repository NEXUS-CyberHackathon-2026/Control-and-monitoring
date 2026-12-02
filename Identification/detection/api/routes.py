"""נקודות הכניסה של הרכיב (FastAPI).

GET  /health           → {"service": "detect", "status": "ok"}
POST /detect           → DETECTION לפי החוזה (זה מה שהבקרה צורכת)
POST /detect/analysis  → דוח ניתוח מלא לאותה בקשה (אופציונלי, לדמו/פרונט/מחקר)
POST /detect/full      → שניהם מאותה הרצה: {"detection": DETECTION, "analysis": דוח מלא}
                         (הבקרה משתמשת בזה כדי לשמור את הניתוח בלי להריץ את המנוע פעמיים)
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

import config
from api.schemas import DetectRequest, Detection, DetectionFull, DetectionReport, Health
from engine.detection_engine import DetectionEngine, WindowError

router = APIRouter()

# נטען פעם אחת בהפעלת השרת. חוק שבור ב-YAML → השרת לא יעלה (עדיף מאשר באמצע הדמו).
engine = DetectionEngine.from_config()


@router.get("/health", response_model=Health)
def health() -> Health:
    return Health(service=config.SERVICE_NAME, status="ok")


@router.post("/detect", response_model=Detection)
def detect(request: DetectRequest) -> Detection:
    try:
        outcome = engine.analyze(request.window_start, request.window_end, request.events)
    except WindowError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return Detection(**outcome.contract)


@router.post("/detect/analysis", response_model=DetectionReport)
def detect_analysis(request: DetectRequest) -> DetectionReport:
    try:
        outcome = engine.analyze(request.window_start, request.window_end, request.events)
    except WindowError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return DetectionReport(**outcome.report)


@router.post("/detect/full", response_model=DetectionFull)
def detect_full(request: DetectRequest) -> DetectionFull:
    try:
        outcome = engine.analyze(request.window_start, request.window_end, request.events)
    except WindowError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return DetectionFull(detection=Detection(**outcome.contract), analysis=DetectionReport(**outcome.report))
