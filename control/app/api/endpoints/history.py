"""B4: היסטוריה לקריאה בלבד – השלמת נתונים אחרי רענון/ניתוק, עם דפדוף וסינון זמן.

דפדוף לפי seq (סדר הקבלה בבקרה): הלקוח שומר את ה-seq האחרון שראה (גם הודעות WS של event/detection
נושאות seq) ומבקש after_seq=<האחרון>. סינון since/until לפי זמן האירוע (event.time / window_end).
אין כאן שום פעולה שמשנה מצב.
"""
from datetime import datetime

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.models.contracts import AppliedAction, ContainmentOptions, DetectionRecord, RecoveryResult

router = APIRouter(tags=["history"])

MAX_PAGE = 2000


def _state(request: Request):
    return request.app.state.orchestration.state


def _incident_or_404(request: Request, incident_id: str):
    incident = _state(request).get_incident(incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return incident


@router.get("/events")
def list_events(request: Request, after_seq: int = Query(0, ge=0), since: datetime | None = None,
                until: datetime | None = None, component_id: str | None = None, event_type: str | None = None,
                severity: str | None = None, limit: int = Query(500, ge=1, le=MAX_PAGE)) -> dict:
    state = _state(request)
    items, next_after, has_more = state.events_page(after_seq, since, until, limit, component_id, event_type,
                                                    severity)
    return {"items": [{"seq": seq, "event": event.model_dump(mode="json")} for seq, event in items],
            "next_after_seq": next_after, "has_more": has_more, "latest_seq": state.latest_seq()}


@router.get("/events/{event_id}")
def get_event(event_id: str, request: Request) -> dict:
    state = _state(request)
    event = state.get_event(event_id)
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    detection = state.detection_for_event(event_id)
    incident_ids = [i.incident_id for i in state.list_incidents() if any(e.event_id == event_id for e in i.events)]
    return {"seq": state.event_seq(event_id), "event": event.model_dump(mode="json"),
            "detection": detection.model_dump(mode="json") if detection else None,
            "incident_ids": incident_ids}


@router.get("/detections")
def list_detections(request: Request, after_seq: int = Query(0, ge=0), since: datetime | None = None,
                    until: datetime | None = None, verdict: str | None = None,
                    limit: int = Query(500, ge=1, le=MAX_PAGE)) -> dict:
    records, has_more = _state(request).detections_page(after_seq, since, until, verdict, limit)
    return {"items": [r.model_dump(mode="json") for r in records],
            "next_after_seq": records[-1].seq if records else after_seq, "has_more": has_more}


@router.get("/detections/{detection_id}", response_model=DetectionRecord)
def get_detection(detection_id: str, request: Request) -> DetectionRecord:
    record = _state(request).get_detection(detection_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection not found")
    return record


@router.get("/detections/{detection_id}/analysis")
def get_detection_analysis(detection_id: str, request: Request) -> dict:
    """B1: הניתוח המלא (Random Forest, Isolation Forest, חוקים, מאפיינים, fusion) כפי שהתקבל בזמן הזיהוי."""
    state = _state(request)
    record = state.get_detection(detection_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Detection not found")
    analysis = state.get_analysis(detection_id)
    if analysis is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail="Full analysis not available (detection service without /detect/full, "
                                   "or evicted by the retention limit)")
    return {"detection_id": detection_id, "record": record.model_dump(mode="json"), "analysis": analysis}


@router.get("/incidents/{incident_id}/events")
def incident_events(incident_id: str, request: Request, offset: int = Query(0, ge=0),
                    limit: int = Query(500, ge=1, le=MAX_PAGE)) -> dict:
    incident = _incident_or_404(request, incident_id)
    page = incident.events[offset:offset + limit]
    return {"items": [e.model_dump(mode="json") for e in page], "total": len(incident.events),
            "offset": offset, "has_more": offset + limit < len(incident.events)}


@router.get("/incidents/{incident_id}/detections")
def incident_detections(incident_id: str, request: Request, offset: int = Query(0, ge=0),
                        limit: int = Query(500, ge=1, le=MAX_PAGE)) -> dict:
    """B2: יומן הקיבוץ המלא – כל זיהוי שצורף, למה, ואילו אירועים הוסיף."""
    _incident_or_404(request, incident_id)
    log = _state(request).merge_log(incident_id)
    return {"items": [e.model_dump(mode="json") for e in log[offset:offset + limit]], "total": len(log),
            "offset": offset, "has_more": offset + limit < len(log)}


@router.get("/incidents/{incident_id}/options", response_model=ContainmentOptions)
def incident_options(incident_id: str, request: Request) -> ContainmentOptions:
    _incident_or_404(request, incident_id)
    options = _state(request).get_options(incident_id)
    if options is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No containment options for incident")
    return options


@router.get("/incidents/{incident_id}/recovery", response_model=list[RecoveryResult])
def incident_recovery(incident_id: str, request: Request) -> list[RecoveryResult]:
    _incident_or_404(request, incident_id)
    return _state(request).list_recoveries(incident_id)


@router.get("/incidents/{incident_id}/actions", response_model=list[AppliedAction])
def incident_actions(incident_id: str, request: Request) -> list[AppliedAction]:
    _incident_or_404(request, incident_id)
    return _state(request).list_applied_actions(incident_id)


@router.get("/components")
def list_components(request: Request) -> list[dict]:
    state = _state(request)
    statuses = {s.component_id: s.status for s in state.component_statuses()}
    return [{**asset.model_dump(mode="json"), "status": statuses.get(asset.component_id)} for asset in state.assets]


@router.get("/stats")
def stats(request: Request) -> dict:
    return _state(request).stats()
