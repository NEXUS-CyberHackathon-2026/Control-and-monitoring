"""נרמול: רשומה גולמית → EVENT אחיד ומועשר.

מקבל שני פורמטים (לפי event_examples.json):
  1. רשומת Control  – {"source", "received_at", "raw"}
     city_system: raw = "<timestamp> <component_id> <EVENT_TYPE> key=value ..."
     police/mda/waze: raw = מילון (כולל generator_event_id ו-severity שהמחולל מוסיף)
  2. אירוע dataset מלא – 8 שדות: event_id, timestamp, received_at, source, component_id,
     event_type, severity, raw (raw הוא תמיד מילון)

הפלט שומר על שדות החוזה (02_event.json): event_id, time, source, component_id, event_type, actor, details
ומוסיף שדות שמיועדים לגרפים ולחיפוש אנומליות:
  received_at, ingest_delay_sec, severity, severity_level, generator_event_id,
  component_type, zone, category, metrics (מספרים בלבד), tags (מחרוזות לסינון)
"""
from __future__ import annotations

from datetime import datetime, timezone

from processing.catalog import (CATEGORY, DEFAULT_SEVERITY, FAILED_NETWORK_RESULTS, KNOWN_SIGN_MESSAGES,
                                KNOWN_TRAFFIC_PLANS, PRIVILEGED_ROLES, ROUTINE_FLOWS, COMMON_PORTS,
                                SAFE_GREEN_SEC, SEVERITY_LEVEL, SOURCES, STATUS_LEVEL, STRONG_AUTH_METHODS,
                                WEAK_AUTH_METHODS, Catalog, is_external_ip, location_component, text_component)

TRACKING_KEYS = ("generator_event_id", "severity")


class ParseError(ValueError):
    """רשומה שאי אפשר לפרסר. ההודעה מוחזרת ללקוח."""


# ===== עזרי ערכים וזמן =====

def to_value(text: str):
    """'30' → 30, '0.5' → 0.5, 'true' → True; כל השאר נשאר מחרוזת ('10.0.0.5', 'mgmt-01')."""
    if text in ("true", "false"):
        return text == "true"
    try:
        return int(text)
    except ValueError:
        pass
    try:
        number = float(text)
    except ValueError:
        return text
    return number if number == number and abs(number) != float("inf") else text   # לא NaN/inf


def parse_time(value) -> datetime:
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and value.strip():
        moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    else:
        raise ParseError(f"invalid timestamp: {value!r}")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def iso(moment: datetime | None) -> str | None:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ") if moment else None


def _number(value):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return value
    return None


# ===== פענוח לפי מקור =====

def _parse_city_line(raw: str):
    """'<time> <component> <TYPE> k=v ...' → (time, component, type, details)."""
    if not isinstance(raw, str):
        raise ParseError("city_system raw must be a string")
    tokens = raw.split()
    if len(tokens) < 3:
        raise ParseError("city_system raw must start with '<timestamp> <component_id> <EVENT_TYPE>'")
    timestamp, component_id, event_type, *pairs = tokens
    details = {}
    for pair in pairs:
        if "=" not in pair:
            raise ParseError(f"malformed key=value pair: {pair!r}")
        key, value = pair.split("=", 1)
        details[key] = to_value(value)
    return timestamp, component_id, event_type, details


def _decode(record: dict):
    """מחזיר (event_id, time, received_at, source, component_hint, event_type, severity, details)."""
    if not isinstance(record, dict):
        raise ParseError("record must be a JSON object")
    source = record.get("source")
    if source not in SOURCES:
        raise ParseError(f"unknown source: {source!r}")
    raw = record.get("raw")
    received_at = parse_time(record["received_at"]) if record.get("received_at") else None

    # פורמט dataset מלא (8 שדות): raw תמיד מילון, ויש event_type/timestamp בחוץ
    if "event_type" in record and isinstance(raw, dict):
        details = dict(raw)
        time = parse_time(record.get("timestamp") or record.get("time") or record.get("received_at"))
        return (record.get("event_id"), time, received_at, source, record.get("component_id"),
                str(record["event_type"]), record.get("severity"), details)

    if source == "city_system":
        timestamp, component_id, event_type, details = _parse_city_line(raw)
        return (None, parse_time(timestamp), received_at, source, component_id, event_type, None, details)

    if not isinstance(raw, dict):
        raise ParseError(f"{source} raw must be an object")
    details = dict(raw)
    if source == "police":
        time = parse_time(details.pop("report_time", None) or record.get("received_at"))
        return None, time, received_at, source, None, "POLICE_REPORT", None, details
    if received_at is None:
        raise ParseError("received_at is required")
    event_type = "PRIORITY_REQUEST" if source == "mda" else "TRAFFIC_ALERT"
    return None, received_at, received_at, source, None, event_type, None, details


def _resolve_component(catalog: Catalog, source, hint, event_type, details):
    component_id = catalog.resolve(hint)
    if source == "city_system":
        if component_id is None:
            raise ParseError(f"unknown component: {hint}")
        return component_id
    if component_id:
        return component_id
    if source == "police":
        return text_component(details.get("text")) or location_component(details.get("location"))
    if source == "mda":
        return catalog.resolve(details.get("intersection")) or location_component(details.get("intersection"))
    return location_component(details.get("street"))


# ===== העשרה: מדדים מספריים ותגיות =====

def _enrich(event_type, details, catalog: Catalog, component_id):
    """מחזיר (metrics, tags) ומוסיף ל-details שדות נגזרים (src_component/dst_component)."""
    metrics, tags = {}, []

    status = details.get("status")
    if isinstance(status, str):
        tags.append(f"status:{status}")
        if status in STATUS_LEVEL:
            metrics["status_level"] = STATUS_LEVEL[status]
    if details.get("reason"):
        tags.append(f"reason:{details['reason']}")
    if details.get("error_code"):
        tags.append(f"error:{details['error_code']}")

    if event_type in ("HEALTH", "STATUS"):
        if details.get("metric") == "cpu_pct" and _number(details.get("value")) is not None:
            metrics["cpu_pct"] = details["value"]
        for key in ("memory_pct", "uptime_sec", "battery", "signal_dbm", "fps", "latency_ms", "green_sec",
                    "error_count"):
            if _number(details.get(key)) is not None:
                metrics[key] = details[key]
        for key in ("occupied", "ready"):
            if isinstance(details.get(key), bool):
                metrics[key] = int(details[key])
        if "stream" in details:
            metrics["stream_ok"] = int(details["stream"] == "ok")
        if "uptime_sec" in metrics and metrics["uptime_sec"] < 300:
            tags.append("recent_restart")
        if details.get("plan") and details["plan"] not in KNOWN_TRAFFIC_PLANS:
            tags.append("unknown_plan")
        if details.get("message") and details["message"] not in KNOWN_SIGN_MESSAGES:
            tags.append("unknown_sign_message")
        green = _number(details.get("green_sec"))
        if green is not None and not (SAFE_GREEN_SEC[0] <= green <= SAFE_GREEN_SEC[1]):
            tags.append("unsafe_green_sec")
        if details.get("firmware_version"):
            tags.append("firmware_changed")

    elif event_type == "NETWORK":
        src_ip, dst_ip = details.get("src_ip"), details.get("dst_ip")
        src_component = catalog.component_for_ip(src_ip) or component_id
        dst_component = catalog.component_for_ip(dst_ip)
        details.setdefault("src_component", src_component)
        if dst_component:
            details.setdefault("dst_component", dst_component)
        for key in ("bytes_sent", "bytes_received", "duration_ms", "dst_port"):
            if _number(details.get(key)) is not None:
                metrics[key] = details[key]
        src_external, dst_external = is_external_ip(src_ip), is_external_ip(dst_ip)
        metrics["external_src"] = int(bool(src_external))
        metrics["external_dst"] = int(bool(dst_external))
        result = details.get("result")
        metrics["failed"] = int(result in FAILED_NETWORK_RESULTS)
        if result:
            tags.append(f"result:{result}")
        duration = _number(details.get("duration_ms"))
        if duration and _number(details.get("bytes_sent")) is not None:
            metrics["throughput_bps"] = round(details["bytes_sent"] * 8 * 1000 / max(duration, 1))
        if dst_external:
            tags.append("external_dst")
            metrics["bytes_out_external"] = details.get("bytes_sent", 0)
        if src_external:
            tags.append("external_src")
        port = details.get("dst_port")
        known_flow = (src_component, dst_component, port) in ROUTINE_FLOWS
        if dst_component and not known_flow:
            tags.append("unusual_flow")
        if isinstance(port, int) and port not in COMMON_PORTS:
            tags.append("uncommon_port")
        metrics["known_flow"] = int(known_flow)

    elif event_type in ("LOGIN", "LOGIN_FAILED"):
        external = is_external_ip(details.get("src_ip"))
        metrics["external_src"] = int(bool(external))
        metrics["success"] = int(event_type == "LOGIN")
        if external:
            tags.append("external_src")
        method = details.get("method")
        if method in STRONG_AUTH_METHODS:
            tags.append("strong_auth")
        if method in WEAK_AUTH_METHODS:
            tags.append("weak_auth")
        if details.get("user") in ("admin", "root", "maintenance"):
            tags.append("privileged_account")
        source_component = catalog.component_for_ip(details.get("src_ip"))
        if source_component:   # התחברות שמגיעה מרכיב עירוני (לא מעמדת מפעיל) – קפיצה בין רכיבים
            details.setdefault("src_component", source_component)
            tags.append("login_from_component")
        tags.append("auth_failure" if event_type == "LOGIN_FAILED" else "auth_success")

    elif event_type == "CONFIG_CHANGE":
        old, new = _number(details.get("old")), _number(details.get("new"))
        if old is not None and new is not None:
            metrics["old"], metrics["new"], metrics["delta"] = old, new, new - old
            metrics["delta_pct"] = round(100 * (new - old) / old, 1) if old else 0.0
        if details.get("param") == "green_sec" and new is not None and \
                not (SAFE_GREEN_SEC[0] <= new <= SAFE_GREEN_SEC[1]):
            tags.append("unsafe_green_sec")
        if details.get("param") == "plan" and details.get("new") not in KNOWN_TRAFFIC_PLANS:
            tags.append("unknown_plan")
        if details.get("param"):
            tags.append(f"param:{details['param']}")
        tags.append("change")

    elif event_type == "CONTENT_CHANGE":
        if details.get("new_text") not in KNOWN_SIGN_MESSAGES:
            tags.append("unknown_sign_message")
        if details.get("src_ip") and is_external_ip(details["src_ip"]):
            tags.append("external_src")
            metrics["external_src"] = 1
        tags.append("change")

    elif event_type == "PRIVILEGE_CHANGE":
        escalation = str(details.get("new_role", "")).lower() in PRIVILEGED_ROLES and \
            str(details.get("old_role", "")).lower() not in PRIVILEGED_ROLES
        metrics["escalation"] = int(escalation)
        if escalation:
            tags.append("privilege_escalation")
        if details.get("user") == details.get("target_user"):
            tags.append("self_granted")

    elif event_type == "TRAFFIC_ALERT":
        for key in ("level", "reports"):
            if _number(details.get(key)) is not None:
                metrics[key] = details[key]
        if details.get("alert_type"):
            tags.append(f"alert:{details['alert_type']}")

    elif event_type == "PRIORITY_REQUEST":
        metrics["granted"] = int(details.get("result") == "granted")
        if details.get("result") == "denied":
            tags.append("priority_denied")

    elif event_type == "POLICE_REPORT":
        if details.get("report_type"):
            tags.append(f"report:{details['report_type']}")

    return metrics, tags


# ===== הפונקציה הראשית =====

def normalize(record: dict, catalog: Catalog, event_id: str | None = None) -> dict:
    """רשומה גולמית (Control או dataset) → EVENT מועשר. זורק ParseError על קלט פגום."""
    try:
        dataset_id, time, received_at, source, hint, event_type, severity, details = _decode(record)
    except (KeyError, TypeError, ValueError) as error:
        if isinstance(error, ParseError):
            raise
        raise ParseError(f"{type(error).__name__}: {error}") from error

    # שדות המעקב של המחולל יוצאים מ-details לשדות עליונים
    generator_event_id = details.pop("generator_event_id", None) or dataset_id
    severity = details.pop("severity", None) or severity or DEFAULT_SEVERITY.get(event_type, "informational")
    if severity not in SEVERITY_LEVEL:
        severity = "informational"

    component_id = _resolve_component(catalog, source, hint, event_type, details)
    actor = details.pop("actor", None)
    if actor is not None:
        actor = catalog.resolve(actor) or str(actor)
    metrics, tags = _enrich(event_type, details, catalog, component_id)
    if actor and component_id and actor == component_id:
        tags.append("local_change")
    tags = sorted(set(tags))

    delay = (received_at - time).total_seconds() if received_at else None
    return {
        # --- שדות החוזה (02_event.json) ---
        "event_id": event_id or generator_event_id or "evt-unassigned",
        "time": iso(time),
        "source": source,
        "component_id": component_id,
        "event_type": event_type,
        "actor": actor,
        "details": details,
        # --- העשרה לגרפים ולחיפוש אנומליות ---
        "received_at": iso(received_at),
        "ingest_delay_sec": delay,
        "severity": severity,
        "severity_level": SEVERITY_LEVEL[severity],
        "generator_event_id": generator_event_id,
        "component_type": catalog.component_type(component_id),
        "zone": catalog.zone(component_id),
        "category": CATEGORY.get(event_type, "other"),
        "metrics": metrics,
        "tags": tags,
    }
