"""חילוץ מאפיינים (features) מחלון אירועים – הקלט של המודלים.

העיקרון (לפי הספרות על הבחנה בין תקלה לתקיפה במערכות שליטה ובקרה):
גלאי אנומליות לבד לא מבדיל בין תקלה לתקיפה, ולכן כל מאפיין כאן מקודד *תכונה* שמבדילה ביניהן:
  • תקיפה = כוונה: מקור חיצוני, ניצול הזדהות (כישלונות→הצלחה, סיסמת ברירת מחדל), שינויים לא בטיחותיים,
    הסלמת הרשאות, תנועה רוחבית (התחברות מרכיב), סריקה (הרבה פורטים/denied), הוצאת מידע.
  • תקלה = פיזיקה: ירידה הדרגתית במדדים, קודי שגיאה, timeouts (ולא denied), השפעה על רכיבים תלויים,
    התאוששות (reconnected/repaired) – בלי actor ובלי שינויי הגדרות.
  • פעילות "חשודה אבל תקינה": גיבוי (תעבורה גדולה לכתובת קבועה), MFA מהבית, עדכון תוכנה.

כל מאפיין גם זוכר אילו אירועים יצרו אותו – כך שהחלטה של המודל מגיעה עם ראיות (event_id).
עובד גם על Event של המנוע וגם על dict (פלט ה-Parser).
"""
from __future__ import annotations

import ipaddress
import math
from collections import Counter, defaultdict

PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
KNOWN_SIGN_MESSAGES = {"DRIVE_SAFE", "TRAFFIC_AHEAD", "ROADWORK_AHEAD", "SLOW_DOWN", "USE_PUBLIC_TRANSPORT",
                       "EVENT_TRAFFIC", "BLANK", "DRIVE_SLOW"}
KNOWN_PLANS = {"normal", "rush_hour", "night", "event_plan", "local_fixed_plan"}
SAFE_GREEN = (10, 90)
PRIVILEGED_ROLES = {"admin", "administrator", "root", "superuser"}
ROUTINE_FLOWS = {("tc-01", "mgmt-01", 443), ("cam-01", "mgmt-01", 554), ("mgmt-01", "vms-01", 443),
                 ("pk-01", "mgmt-01", 1883), ("prio-01", "tc-01", 443), ("mgmt-01", "cam-01", 554),
                 ("vms-01", "mgmt-01", 443)}
RECOVERY_REASONS = {"reconnected", "repaired", "link_restored", "load_normalized", "battery_replaced",
                    "traffic_light_restored"}
BENIGN_REASONS = {"backup_job", "backup_completed", "software_update", "reboot_after_update", "update_completed",
                  "planned_restart", "network_maintenance", "power_saving_cycle"}

# סדר קבוע של המאפיינים – המודל השמור תלוי בו
FEATURES = [
    # --- הזדהות ---
    "login_failed", "login_success", "max_failed_per_ip", "failed_external", "success_external",
    "success_after_failures", "success_external_no_mfa", "weak_auth_success", "login_from_component",
    "distinct_failed_users", "account_locked", "privilege_escalation",
    # --- רשת ---
    "net_events", "net_failed", "net_timeout", "net_denied_reset", "log_external_bytes", "log_max_external_flow",
    "external_flows", "distinct_external_dst", "max_ports_per_src", "max_dst_per_src", "unusual_flows",
    "uncommon_port_flows", "timeout_ratio",
    # --- שינויים ---
    "config_changes", "content_changes", "unsafe_green_change", "unknown_plan_change", "unknown_sign_change",
    "local_change", "change_external_src", "change_by_external_user", "change_by_admin",
    # --- טלמטריה ---
    "status_degraded", "status_down", "status_error", "error_codes", "max_error_count", "max_cpu",
    "max_memory", "min_fps", "log_max_latency", "min_battery", "recovery_reasons", "benign_reasons",
    "heartbeat_unknown_message", "heartbeat_unsafe_green", "components_with_problems",
    # --- הקשר חיצוני ---
    "max_waze_level", "waze_heavy", "police_reports", "police_sign", "priority_denied",
    # --- כללי ---
    "events", "warnings", "errors_critical",
]


def is_external(ip) -> bool:
    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return not any(address in net for net in PRIVATE_NETS)


def _get(event, name, default=None):
    if isinstance(event, dict):
        return event.get(name, default)
    return getattr(event, name, default)


def _num(value, default=None):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return value
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


class WindowFeatures:
    """מאפייני חלון + המיפוי מאפיין → אירועים שתרמו לו."""

    def __init__(self):
        self.values = {name: 0.0 for name in FEATURES}
        self.events = defaultdict(list)     # feature → [event_id]
        self.components = defaultdict(set)  # feature → {component_id}

    def add(self, name, event, amount=1.0, component=None):
        self.values[name] += amount
        self.events[name].append(_get(event, "event_id"))
        comp = component or _get(event, "component_id")
        if comp:
            self.components[name].add(comp)

    def mark(self, name, value, event=None, component=None):
        """מאפיין מסוג מקסימום/מינימום: שומר ערך ואת האירוע שקבע אותו."""
        self.values[name] = value
        if event is not None:
            self.events[name] = [_get(event, "event_id")]
            comp = component or _get(event, "component_id")
            self.components[name] = {comp} if comp else set()

    def vector(self) -> list[float]:
        return [float(self.values[name]) for name in FEATURES]


def extract(events, component_by_ip=None) -> WindowFeatures:
    """events: רשימת Event/dict ממוינת לפי זמן. component_by_ip: פונקציה IP → רכיב (לא חובה)."""
    component_by_ip = component_by_ip or (lambda ip: None)
    f = WindowFeatures()
    v = f.values
    failures_by_ip = Counter()
    failed_users = set()
    external_logins = {}        # user → event
    ports_by_src, dst_by_src = defaultdict(set), defaultdict(set)
    external_dsts = set()
    external_bytes, max_flow = 0, 0
    min_fps, min_battery, max_latency = 30.0, 100.0, 0.0
    problem_components = set()

    for e in events:
        etype, comp, source = _get(e, "event_type"), _get(e, "component_id"), _get(e, "source")
        d = _get(e, "details") or {}
        v["events"] += 1
        severity = _get(e, "severity") or d.get("severity")
        if severity == "warning":
            v["warnings"] += 1
        elif severity in ("error", "critical"):
            v["errors_critical"] += 1
        src_ip = d.get("src_ip")

        if etype == "LOGIN_FAILED":
            f.add("login_failed", e)
            failures_by_ip[src_ip] += 1
            failed_users.add(d.get("user"))
            if is_external(src_ip):
                f.add("failed_external", e)
            if d.get("reason") == "account_locked":
                f.add("account_locked", e)
            if component_by_ip(src_ip):
                f.add("login_from_component", e)
        elif etype == "LOGIN":
            f.add("login_success", e)
            method = d.get("method")
            if failures_by_ip[src_ip] >= 3:
                f.add("success_after_failures", e)
            if is_external(src_ip):
                f.add("success_external", e)
                external_logins[d.get("user")] = e
                if method != "vpn_mfa":
                    f.add("success_external_no_mfa", e)
            if method == "default_password":
                f.add("weak_auth_success", e)
            if component_by_ip(src_ip):
                f.add("login_from_component", e)
                external_logins[d.get("user")] = e
        elif etype == "PRIVILEGE_CHANGE":
            if str(d.get("new_role", "")).lower() in PRIVILEGED_ROLES and \
                    str(d.get("old_role", "")).lower() not in PRIVILEGED_ROLES:
                f.add("privilege_escalation", e)

        elif etype == "NETWORK":
            f.add("net_events", e)
            result = d.get("result")
            dst_ip, port = d.get("dst_ip"), d.get("dst_port")
            if result in ("denied", "reset", "timeout"):
                f.add("net_failed", e)
            if result == "timeout":
                f.add("net_timeout", e)
            elif result in ("denied", "reset"):
                f.add("net_denied_reset", e)
            src_key = src_ip or comp
            if port is not None:
                ports_by_src[src_key].add(port)
            if dst_ip:
                dst_by_src[src_key].add(dst_ip)
            sent = _num(d.get("bytes_sent"), 0) or 0
            if is_external(dst_ip):
                f.add("external_flows", e)
                external_dsts.add(dst_ip)
                external_bytes += sent
                if sent > max_flow:
                    max_flow = sent
                    f.mark("log_max_external_flow", 0, e)
            src_comp = d.get("src_component") or component_by_ip(src_ip) or comp
            dst_comp = d.get("dst_component") or component_by_ip(dst_ip)
            if dst_comp and (src_comp, dst_comp, port) not in ROUTINE_FLOWS:
                f.add("unusual_flows", e)
            if isinstance(port, int) and port not in (443, 554, 1883, 873):
                f.add("uncommon_port_flows", e)

        elif etype in ("CONFIG_CHANGE", "CONTENT_CHANGE"):
            f.add("config_changes" if etype == "CONFIG_CHANGE" else "content_changes", e)
            actor, user = _get(e, "actor") or d.get("actor"), d.get("user")
            if etype == "CONFIG_CHANGE":
                new = d.get("new")
                if d.get("param") == "green_sec" and _num(new) is not None and \
                        not SAFE_GREEN[0] <= _num(new) <= SAFE_GREEN[1]:
                    f.add("unsafe_green_change", e)
                if d.get("param") == "plan" and new not in KNOWN_PLANS:
                    f.add("unknown_plan_change", e)
            elif d.get("new_text") not in KNOWN_SIGN_MESSAGES:
                f.add("unknown_sign_change", e)
            if actor and actor == comp:
                f.add("local_change", e)
            if d.get("src_ip") and is_external(d["src_ip"]):
                f.add("change_external_src", e)
            if user in external_logins:
                f.add("change_by_external_user", e)
                f.events["change_by_external_user"].append(_get(external_logins[user], "event_id"))
            if user in ("admin", "root", "maintenance"):
                f.add("change_by_admin", e)

        elif etype in ("STATUS", "HEALTH") and source == "city_system":
            status = d.get("status")
            if status == "degraded":
                f.add("status_degraded", e)
            elif status == "down":
                f.add("status_down", e)
            elif status == "error":
                f.add("status_error", e)
            if status in ("degraded", "down", "error") and d.get("reason") not in BENIGN_REASONS:
                problem_components.add(comp)
            if d.get("error_code"):
                f.add("error_codes", e)
            if _num(d.get("error_count")) is not None and d["error_count"] > v["max_error_count"]:
                f.mark("max_error_count", d["error_count"], e)
            if d.get("metric") == "cpu_pct" and _num(d.get("value")) is not None and d["value"] > v["max_cpu"]:
                f.mark("max_cpu", d["value"], e)
            if _num(d.get("memory_pct")) is not None and d["memory_pct"] > v["max_memory"]:
                f.mark("max_memory", d["memory_pct"], e)
            if _num(d.get("fps")) is not None and d["fps"] < min_fps:
                min_fps = d["fps"]
                f.mark("min_fps", 0, e)
            if _num(d.get("latency_ms")) is not None and d["latency_ms"] > max_latency:
                max_latency = d["latency_ms"]
                f.mark("log_max_latency", 0, e)
            if _num(d.get("battery")) is not None and d["battery"] < min_battery:
                min_battery = d["battery"]
                f.mark("min_battery", 0, e)
            if d.get("reason") in RECOVERY_REASONS:
                f.add("recovery_reasons", e)
            if d.get("reason") in BENIGN_REASONS:
                f.add("benign_reasons", e)
            if d.get("message") and d["message"] not in KNOWN_SIGN_MESSAGES:
                f.add("heartbeat_unknown_message", e)
            green = _num(d.get("green_sec"))
            if green is not None and not SAFE_GREEN[0] <= green <= SAFE_GREEN[1]:
                f.add("heartbeat_unsafe_green", e)

        elif etype == "TRAFFIC_ALERT":
            level = _num(d.get("level"), 0) or 0
            if level > v["max_waze_level"]:
                f.mark("max_waze_level", level, e)
            if level >= 3:
                f.add("waze_heavy", e)
        elif etype == "POLICE_REPORT":
            f.add("police_reports", e)
            if comp == "vms-01" or "שלט" in str(d.get("text", "")):
                f.add("police_sign", e)
        elif etype == "PRIORITY_REQUEST" and (d.get("result") or d.get("request_status")) == "denied":
            f.add("priority_denied", e)

    v["max_failed_per_ip"] = max(failures_by_ip.values(), default=0)
    v["distinct_failed_users"] = len(failed_users - {None})
    v["log_external_bytes"] = math.log1p(external_bytes)
    v["log_max_external_flow"] = math.log1p(max_flow)
    v["distinct_external_dst"] = len(external_dsts)
    v["max_ports_per_src"] = max((len(p) for p in ports_by_src.values()), default=0)
    v["max_dst_per_src"] = max((len(p) for p in dst_by_src.values()), default=0)
    v["timeout_ratio"] = v["net_timeout"] / v["net_failed"] if v["net_failed"] else 0.0
    v["min_fps"] = min_fps
    v["log_max_latency"] = math.log1p(max_latency)
    v["min_battery"] = min_battery
    v["components_with_problems"] = len(problem_components - {None})
    return f
