"""אנליטיקה זורמת: מקבלת אירועים מנורמלים ומוציאה נתונים מוכנים לגרפים + חריגות ראשוניות.

שלושה סוגי גילוי (כולם אלגוריתמים סטטיסטיים מוכרים, בלי תלויות חיצוניות):
  1. EWMA control chart (Roberts, 1959) – לכל מדד של כל רכיב (cpu, זיכרון, fps, השהיה, סוללה...):
     ממוצע ושונות נעים אקספוננציאלית; ערך שחורג ב-L סטיות תקן מהצפוי = חריגה ("metric_spike").
  2. אותו EWMA על ספירות לכל דלי זמן (כישלונות התחברות, חיבורים שנכשלו, בתים לחו"ל...) = "rate_spike".
  3. Novelty – דבר שלא נראה קודם: IP חיצוני חדש, זרימת רשת חדשה, משתמש חדש ברכיב,
     ותגיות מסוכנות מהנרמול (הודעת שלט לא מוכרת, הסלמת הרשאות, משך ירוק לא בטיחותי).

הפלט (charts()) הוא JSON שמתאים ישירות לספריות גרפים (Recharts / Chart.js / Plotly):
  רשימות של נקודות {"t": ISO, ...} לפי דלי זמן, סדרות לפי רכיב, heatmap, וגרף תקשורת.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from processing.catalog import CATEGORIES, ROUTINE_FLOWS, SEVERITIES, is_external_ip

# מדדים שנבדקים ב-EWMA: שם → (יחידה, רצפת סטיית תקן, כיוון חשוד: "up"/"down"/"both")
TRACKED_METRICS = {
    "cpu_pct": ("%", 3.0, "up"),
    "memory_pct": ("%", 3.0, "up"),
    "fps": ("fps", 1.0, "down"),
    "latency_ms": ("ms", 25.0, "up"),
    "battery": ("%", 2.0, "down"),
    "signal_dbm": ("dBm", 4.0, "down"),
    "green_sec": ("s", 2.0, "both"),
    "bytes_sent": ("B", 50_000.0, "up"),
    "duration_ms": ("ms", 200.0, "up"),
    "status_level": ("level", 0.25, "up"),
    "ingest_delay_sec": ("s", 2.0, "up"),
}

# ספירות לכל דלי זמן שנבדקות ב-EWMA (rate spikes)
RATE_COUNTERS = ("events", "login_failed", "network_failed", "external_bytes_out", "changes",
                 "error_status", "distinct_dst_ports")

# תגיות שמתארות *מצב* של רכיב: בדיווחי STATUS/HEALTH חוזרים הן מסומנות רק במעבר (פעם אחת),
# אחרת כל heartbeat של שלט שעדיין מציג הודעה זדונית היה נספר כחריגה חדשה
STATE_TAGS = {"unsafe_green_sec", "unknown_sign_message", "unknown_plan"}
STATE_TAG_FIELD = {"unsafe_green_sec": "green_sec", "unknown_sign_message": "message", "unknown_plan": "plan"}

# תגיות מהנרמול שמסמנות חריגה מיידית: תגית → (ציון 0-1, הסבר)
RULE_TAGS = {
    "privilege_escalation": (0.9, "privilege escalated to an admin role"),
    "unknown_sign_message": (0.8, "road sign shows a message outside the approved list"),
    "unsafe_green_sec": (0.8, "traffic-light green time outside the safe range"),
    "unknown_plan": (0.7, "unknown traffic-light plan"),
    "weak_auth": (0.6, "login with a default password"),
    "login_from_component": (0.7, "login originating from a city component (possible lateral movement)"),
}


class EWMA:
    """EWMA control chart: ממוצע ושונות נעים. update() מחזיר z לפני העדכון (None בזמן חימום)."""

    __slots__ = ("alpha", "warmup", "min_std", "mean", "var", "count")

    def __init__(self, alpha: float = 0.2, warmup: int = 10, min_std: float = 1.0):
        self.alpha, self.warmup, self.min_std = alpha, warmup, min_std
        self.mean, self.var, self.count = 0.0, 0.0, 0

    @property
    def std(self) -> float:
        return max(math.sqrt(self.var), self.min_std, 0.05 * abs(self.mean))

    def update(self, value: float):
        """מחזיר (expected, std, z) – z=None בזמן החימום."""
        self.count += 1
        if self.count == 1:
            self.mean = float(value)
            return self.mean, self.std, None
        expected, std = self.mean, self.std
        z = (value - expected) / std if self.count > self.warmup else None
        # חריגה קיצונית משפיעה פחות על הבסיס, כדי שתקיפה מתמשכת לא "תלמד" מהר כנורמלית
        weight = self.alpha if z is None or abs(z) < 6 else self.alpha / 4
        diff = value - self.mean
        self.mean += weight * diff
        self.var = (1 - weight) * (self.var + weight * diff * diff)
        return expected, std, z


@dataclass
class Bucket:
    start: datetime
    events: int = 0
    by_category: Counter = field(default_factory=Counter)
    by_severity: Counter = field(default_factory=Counter)
    by_source: Counter = field(default_factory=Counter)
    by_component: Counter = field(default_factory=Counter)
    by_label: Counter = field(default_factory=Counter)
    login_failed: int = 0
    login_success: int = 0
    external_logins: int = 0
    network_failed: int = 0
    external_bytes_out: int = 0
    bytes_total: int = 0
    changes: int = 0
    privilege_changes: int = 0
    error_status: int = 0
    anomalies: int = 0
    anomalies_by_component: Counter = field(default_factory=Counter)
    dst_ports_by_src: dict = field(default_factory=lambda: defaultdict(set))
    max_waze_level: int = 0

    @property
    def distinct_dst_ports(self) -> int:
        return max((len(ports) for ports in self.dst_ports_by_src.values()), default=0)

    def counter(self, name: str) -> float:
        return self.distinct_dst_ports if name == "distinct_dst_ports" else getattr(self, name)


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


class StreamAnalytics:
    def __init__(self, bucket_seconds: int = 10, max_buckets: int = 8640, max_points: int = 5000,
                 max_anomalies: int = 5000, z_threshold: float = 4.0, novelty_warmup_minutes: float = 5.0):
        self.bucket_seconds = bucket_seconds
        self.max_buckets = max_buckets
        self.max_points = max_points
        self.z_threshold = z_threshold
        self.novelty_warmup = timedelta(minutes=novelty_warmup_minutes)
        self.reset_state(max_anomalies)

    def reset_state(self, max_anomalies: int | None = None) -> None:
        self.buckets: dict[int, Bucket] = {}
        self.metric_points: dict[tuple, deque] = {}
        self.metric_models: dict[tuple, EWMA] = {}
        self.rate_models: dict[str, EWMA] = {}
        self.closed_until: int | None = None    # דליים שכבר נבדקו ל-rate spike
        self.anomalies: deque = deque(maxlen=max_anomalies or getattr(self.anomalies, "maxlen", 5000))
        self.first_time: datetime | None = None
        self.last_time: datetime | None = None
        self.totals = {"events": 0, "by_source": Counter(), "by_type": Counter(), "by_severity": Counter(),
                       "by_category": Counter(), "by_label": Counter()}
        self.components: dict[str, dict] = {}
        self.seen_external_ips: set = set()
        self.seen_flows: set = set()
        self.seen_user_component: set = set()
        self.active_state_tags: set = set()     # (רכיב, תגית) שכבר דווחו ועדיין פעילים
        self.ip_stats: dict[str, Counter] = defaultdict(Counter)
        self.user_stats: dict[str, Counter] = defaultdict(Counter)
        self.edges: dict[tuple, Counter] = defaultdict(Counter)

    # ------------------------------------------------------------------ ingest
    def _bucket_index(self, moment: datetime) -> int:
        return int(moment.timestamp()) // self.bucket_seconds

    def _bucket(self, index: int) -> Bucket:
        bucket = self.buckets.get(index)
        if bucket is None:
            start = datetime.fromtimestamp(index * self.bucket_seconds, tz=timezone.utc)
            bucket = self.buckets[index] = Bucket(start)
            if len(self.buckets) > self.max_buckets:
                for old in sorted(self.buckets)[: len(self.buckets) - self.max_buckets]:
                    del self.buckets[old]
        return bucket

    def ingest(self, event: dict, label: str | None = None) -> list[dict]:
        """מוסיף אירוע מנורמל. מחזיר את החריגות החדשות שהוא גרם להן."""
        moment = _parse(event["time"])
        self.first_time = moment if self.first_time is None else min(self.first_time, moment)
        self.last_time = moment if self.last_time is None else max(self.last_time, moment)
        index = self._bucket_index(moment)
        found = self._close_buckets(index)
        bucket = self._bucket(index)

        etype, comp, details = event["event_type"], event.get("component_id"), event.get("details") or {}
        metrics, tags = event.get("metrics") or {}, set(event.get("tags") or [])
        subject = comp or event["source"]

        # --- ספירות ---
        bucket.events += 1
        bucket.by_category[event.get("category", "other")] += 1
        bucket.by_severity[event.get("severity", "informational")] += 1
        bucket.by_source[event["source"]] += 1
        bucket.by_component[subject] += 1
        totals = self.totals
        totals["events"] += 1
        totals["by_source"][event["source"]] += 1
        totals["by_type"][etype] += 1
        totals["by_severity"][event.get("severity", "informational")] += 1
        totals["by_category"][event.get("category", "other")] += 1
        if label:
            bucket.by_label[label] += 1
            totals["by_label"][label] += 1

        # --- מצב רכיב ---
        if comp:
            state = self.components.setdefault(comp, {"component_id": comp, "type": event.get("component_type"),
                                                      "zone": event.get("zone"), "events": 0, "anomalies": 0,
                                                      "status": "unknown", "status_level": None,
                                                      "last_seen": None, "last_metrics": {}})
            state["events"] += 1
            state["last_seen"] = event["time"]
            if event["source"] == "city_system" and isinstance(details.get("status"), str):
                state["status"] = details["status"]
                state["status_level"] = metrics.get("status_level")
            if event["source"] == "city_system":
                state["last_metrics"].update({k: v for k, v in metrics.items()
                                              if k in TRACKED_METRICS or k in ("occupied", "ready", "stream_ok")})

        # --- אבטחה ותקשורת ---
        src_ip = details.get("src_ip")
        if etype == "LOGIN_FAILED":
            bucket.login_failed += 1
        elif etype == "LOGIN":
            bucket.login_success += 1
        if etype in ("LOGIN", "LOGIN_FAILED"):
            user = str(details.get("user"))
            self.user_stats[user]["success" if etype == "LOGIN" else "failed"] += 1
            if metrics.get("external_src"):
                bucket.external_logins += 1
                self.user_stats[user]["external"] += 1
            if src_ip:
                self.ip_stats[src_ip]["logins_ok" if etype == "LOGIN" else "logins_failed"] += 1
            found += self._novel_user(event, user, moment)
        if etype == "NETWORK":
            sent = int(metrics.get("bytes_sent", 0))
            bucket.bytes_total += sent
            if metrics.get("failed"):
                bucket.network_failed += 1
            if metrics.get("external_dst"):
                bucket.external_bytes_out += sent
                self.ip_stats[details.get("dst_ip")]["bytes_out"] += sent
            if details.get("dst_port") is not None:
                bucket.dst_ports_by_src[details.get("src_ip") or subject].add(details["dst_port"])
            src_node = details.get("src_component") or details.get("src_ip") or subject
            dst_node = details.get("dst_component") or details.get("dst_ip")
            edge = self.edges[(src_node, dst_node, details.get("dst_port"))]
            edge["count"] += 1
            edge["bytes"] += sent
            edge["failed"] += int(metrics.get("failed", 0))
            found += self._novel_flow(event, src_node, dst_node, details.get("dst_port"), moment)
        for ip in (src_ip, details.get("dst_ip")):
            if ip and is_external_ip(ip):
                self.ip_stats[ip]["events"] += 1
                found += self._novel_ip(event, ip)
        if event.get("category") == "change":
            bucket.changes += 1
        if etype == "PRIVILEGE_CHANGE":
            bucket.privilege_changes += 1
        if (metrics.get("status_level") or 0) >= 2 or details.get("error_code"):
            bucket.error_status += 1
        if etype == "TRAFFIC_ALERT":
            bucket.max_waze_level = max(bucket.max_waze_level, int(metrics.get("level", 0)))

        # --- מדדים (EWMA) ---
        values = dict(metrics)
        if event.get("ingest_delay_sec") is not None:
            values["ingest_delay_sec"] = event["ingest_delay_sec"]
        for metric, value in values.items():
            if metric not in TRACKED_METRICS or isinstance(value, bool):
                continue
            found += self._track_metric(event, subject, metric, float(value), moment)

        # --- תגיות חשודות ---
        for tag in sorted(self._rule_tags(event, subject, tags)):
            score, message = RULE_TAGS[tag]
            found.append(self._anomaly(event, "rule", tag, None, None, None, score, message))

        for anomaly in found:
            self._count_anomaly(anomaly)
        return found

    # ------------------------------------------------------------------ detectors
    def _rule_tags(self, event, subject, tags) -> set:
        """תגיות שמייצרות חריגה עכשיו. תגיות מצב בדיווח מצב – רק במעבר למצב החשוד."""
        fired = tags & RULE_TAGS.keys()
        if event["event_type"] not in ("STATUS", "HEALTH"):
            for tag in fired & STATE_TAGS:           # שינוי שגרם למצב – מסמנים שהמצב כבר דווח
                self.active_state_tags.add((subject, tag))
            return fired
        details = event.get("details") or {}
        for tag in STATE_TAGS - tags:                 # המצב חזר לתקין → אפשר לדווח שוב בעתיד
            if STATE_TAG_FIELD[tag] in details:
                self.active_state_tags.discard((subject, tag))
        out = set()
        for tag in fired:
            if tag in STATE_TAGS:
                if (subject, tag) in self.active_state_tags:
                    continue
                self.active_state_tags.add((subject, tag))
            out.add(tag)
        return out

    def _anomaly(self, event, kind, metric, value, expected, z, score, message, component=None, time=None):
        return {"time": time or event["time"], "event_id": event.get("event_id") if event else None,
                "component_id": component if component is not None else (event or {}).get("component_id"),
                "kind": kind, "metric": metric, "value": value, "expected": expected,
                "z": None if z is None else round(z, 2), "score": round(min(1.0, score), 3), "message": message}

    def _count_anomaly(self, anomaly: dict) -> None:
        self.anomalies.append(anomaly)
        index = self._bucket_index(_parse(anomaly["time"]))
        bucket = self._bucket(index)
        bucket.anomalies += 1
        comp = anomaly.get("component_id") or "external"
        bucket.anomalies_by_component[comp] += 1
        if comp in self.components:
            self.components[comp]["anomalies"] += 1

    def _track_metric(self, event, subject, metric, value, moment) -> list[dict]:
        unit, min_std, direction = TRACKED_METRICS[metric]
        # השהיית הקבלה תלויה במקור (משטרה: עד דקה), לא ברכיב
        key = (event["source"], metric) if metric == "ingest_delay_sec" else (subject, metric)
        model = self.metric_models.get(key)
        if model is None:
            model = self.metric_models[key] = EWMA(min_std=min_std)
        expected, std, z = model.update(value)
        is_anomaly = z is not None and (
            (direction == "up" and z > self.z_threshold) or (direction == "down" and z < -self.z_threshold)
            or (direction == "both" and abs(z) > self.z_threshold))
        points = self.metric_points.get(key)
        if points is None:
            points = self.metric_points[key] = deque(maxlen=self.max_points)
        band = self.z_threshold * std
        lower = expected - band if metric == "signal_dbm" else max(expected - band, 0.0)   # רק dBm שלילי
        points.append({"t": event["time"], "v": value, "expected": round(expected, 2),
                       "upper": round(expected + band, 2), "lower": round(lower, 2),
                       "anomaly": is_anomaly, "event_id": event.get("event_id")})
        if not is_anomaly:
            return []
        message = f"{metric} of {key[0]} = {value:g}{unit} (expected ≈ {expected:.1f}, z = {z:+.1f})"
        return [self._anomaly(event, "metric_spike", metric, value, round(expected, 2), z,
                              abs(z) / (2 * self.z_threshold), message, component=event.get("component_id"))]

    def _close_buckets(self, current_index: int) -> list[dict]:
        """בודק rate spikes לכל דלי שהסתיים (כולל דליים ריקים באמצע = ספירה 0)."""
        if self.closed_until is None:
            self.closed_until = current_index
            return []
        found = []
        # לא חוזרים יותר מ-max_buckets אחורה (פער ענק בזמן)
        start = max(self.closed_until, current_index - self.max_buckets)
        for index in range(start, current_index):
            bucket = self.buckets.get(index)
            for name in RATE_COUNTERS:
                value = float(bucket.counter(name)) if bucket else 0.0
                model = self.rate_models.get(name)
                if model is None:
                    floor = 500_000.0 if name == "external_bytes_out" else 1.0
                    model = self.rate_models[name] = EWMA(alpha=0.1, warmup=30, min_std=floor)
                expected, std, z = model.update(value)
                std = max(std, math.sqrt(max(expected, 0.0)))     # רצפה בסגנון Poisson לספירות
                z = None if z is None else (value - expected) / std
                if z is not None and z > self.z_threshold and value >= 3:
                    time = _iso(datetime.fromtimestamp(index * self.bucket_seconds, tz=timezone.utc))
                    message = (f"{name} = {value:g} in {self.bucket_seconds}s bucket "
                               f"(expected ≈ {expected:.1f}, z = {z:+.1f})")
                    found.append(self._anomaly(None, "rate_spike", name, value, round(expected, 2), z,
                                               z / (2 * self.z_threshold), message, component=None, time=time))
        self.closed_until = max(self.closed_until, current_index)
        return found

    def _in_warmup(self, moment) -> bool:
        return self.first_time is None or moment - self.first_time < self.novelty_warmup

    def _novel_ip(self, event, ip) -> list[dict]:
        if ip in self.seen_external_ips:
            return []
        self.seen_external_ips.add(ip)
        return [self._anomaly(event, "novelty", "new_external_ip", ip, None, None, 0.5,
                              f"first contact with external IP {ip} ({event['event_type']})")]

    def _novel_flow(self, event, src, dst, port, moment) -> list[dict]:
        key = (src, dst, port)
        if key in self.seen_flows:
            return []
        self.seen_flows.add(key)
        if self._in_warmup(moment):
            return []
        return [self._anomaly(event, "novelty", "new_flow", f"{src}->{dst}:{port}", None, None, 0.4,
                              f"new network flow {src} → {dst}:{port}")]

    def _novel_user(self, event, user, moment) -> list[dict]:
        key = (user, event.get("component_id"))
        if key in self.seen_user_component:
            return []
        self.seen_user_component.add(key)
        if self._in_warmup(moment):
            return []
        return [self._anomaly(event, "novelty", "new_user_on_component", user, None, None, 0.3,
                              f"user '{user}' seen on {event.get('component_id')} for the first time")]

    # ------------------------------------------------------------------ outputs
    def _sorted_buckets(self, since: datetime | None = None) -> list[Bucket]:
        buckets = [self.buckets[i] for i in sorted(self.buckets)]
        return [b for b in buckets if since is None or b.start >= since]

    def _filled_buckets(self, since=None) -> list[Bucket]:
        """כולל דליים ריקים, כדי שציר הזמן בגרף יהיה רציף."""
        if not self.buckets:
            return []
        first, last = min(self.buckets), max(self.buckets)
        if since is not None:
            first = max(first, self._bucket_index(since))
        return [self.buckets.get(i) or Bucket(datetime.fromtimestamp(i * self.bucket_seconds, tz=timezone.utc))
                for i in range(first, last + 1)]

    def volume(self, since=None) -> list[dict]:
        """כמות אירועים לכל דלי, לפי קטגוריה וחומרה – לגרף שטח/עמודות מוערם."""
        rows = []
        for b in self._filled_buckets(since):
            row = {"t": _iso(b.start), "total": b.events}
            row.update({c: b.by_category.get(c, 0) for c in CATEGORIES})
            row.update({f"sev_{s}": b.by_severity.get(s, 0) for s in SEVERITIES})
            row["anomalies"] = b.anomalies
            if b.by_label:
                row.update({f"label_{k}": v for k, v in b.by_label.items()})
            rows.append(row)
        return rows

    def security(self, since=None) -> list[dict]:
        """מדדי אבטחה לכל דלי – לגרף קווים."""
        return [{"t": _iso(b.start), "login_failed": b.login_failed, "login_success": b.login_success,
                 "external_logins": b.external_logins, "network_failed": b.network_failed,
                 "external_mb_out": round(b.external_bytes_out / 1e6, 3), "mb_total": round(b.bytes_total / 1e6, 3),
                 "changes": b.changes, "privilege_changes": b.privilege_changes,
                 "error_status": b.error_status, "distinct_dst_ports": b.distinct_dst_ports,
                 "max_waze_level": b.max_waze_level}
                for b in self._filled_buckets(since)]

    def metric_series(self, metric: str, component_id: str | None = None, since=None) -> dict:
        """סדרות של מדד אחד לכל רכיב, כולל פס ה-EWMA (expected/upper/lower) וסימון חריגות."""
        unit = TRACKED_METRICS.get(metric, ("", 0, ""))[0]
        since_text = _iso(since) if since else None
        series = []
        for (subject, name), points in sorted(self.metric_points.items()):
            if name != metric or (component_id and subject != component_id):
                continue
            pts = [p for p in points if since_text is None or p["t"] >= since_text]
            series.append({"component_id": subject, "points": pts})
        return {"metric": metric, "unit": unit, "z_threshold": self.z_threshold, "series": series}

    def available_metrics(self) -> dict:
        out = defaultdict(list)
        for subject, name in sorted(self.metric_points):
            out[name].append(subject)
        return dict(out)

    def heatmap(self, resolution_seconds: int = 60) -> dict:
        """רכיב × זמן: מספר חריגות (וגם חומרה מקסימלית) – לזיהוי מהיר של "איפה ומתי"."""
        step = max(resolution_seconds // self.bucket_seconds, 1)
        rows = self._filled_buckets()
        components = sorted({c for b in rows for c in b.by_component} | set(self.components))
        times, anomalies, events = [], [], []
        for i in range(0, len(rows), step):
            chunk = rows[i:i + step]
            times.append(_iso(chunk[0].start))
            anomalies.append([sum(b.anomalies_by_component.get(c, 0) for b in chunk) for c in components])
            events.append([sum(b.by_component.get(c, 0) for b in chunk) for c in components])
        return {"resolution_seconds": step * self.bucket_seconds, "components": components, "times": times,
                "anomalies": anomalies, "events": events}

    def network_graph(self) -> dict:
        nodes, edges = {}, []
        for (src, dst, port), stats in self.edges.items():
            for node in (src, dst):
                if node is None or node in nodes:
                    continue
                external = bool(is_external_ip(node))
                kind = "external_ip" if external else "component" if node in self.components else "internal_ip"
                nodes[node] = {"id": node, "kind": kind}
            edges.append({"source": src, "target": dst, "port": port, "count": stats["count"],
                          "bytes": stats["bytes"], "failed": stats["failed"],
                          "known": (src, dst, port) in ROUTINE_FLOWS})
        edges.sort(key=lambda e: -e["count"])
        return {"nodes": list(nodes.values()), "edges": edges}

    def recent_anomalies(self, limit: int = 200, component_id=None, kind=None, min_score: float = 0.0) -> list:
        out = [a for a in reversed(self.anomalies)
               if (component_id is None or a.get("component_id") == component_id)
               and (kind is None or a["kind"] == kind) and a["score"] >= min_score]
        return out[:limit]

    def overview(self) -> dict:
        top_ips = sorted(((ip, st) for ip, st in self.ip_stats.items() if ip and is_external_ip(ip)),
                         key=lambda kv: -sum(kv[1].values()))[:15]
        users = sorted(self.user_stats.items(), key=lambda kv: -kv[1]["failed"])[:15]
        anomaly_kinds = Counter(a["kind"] for a in self.anomalies)
        return {
            "window": {"start": _iso(self.first_time) if self.first_time else None,
                       "end": _iso(self.last_time) if self.last_time else None,
                       "bucket_seconds": self.bucket_seconds},
            "totals": {"events": self.totals["events"], "anomalies": len(self.anomalies),
                       "anomalies_by_kind": dict(anomaly_kinds),
                       **{k: dict(v) for k, v in self.totals.items() if k != "events"}},
            "components": sorted(self.components.values(), key=lambda c: c["component_id"]),
            "external_ips": [{"ip": ip, **{k: int(v) for k, v in stats.items()}} for ip, stats in top_ips if ip],
            "users": [{"user": u, **dict(s)} for u, s in users],
            "available_metrics": self.available_metrics(),
        }

    def charts(self, since: datetime | None = None, metrics: list[str] | None = None) -> dict:
        """חבילה אחת עם כל מה שדשבורד צריך."""
        metric_names = metrics or [m for m in TRACKED_METRICS if any(k[1] == m for k in self.metric_points)]
        return {
            "overview": self.overview(),
            "volume": self.volume(since),
            "security": self.security(since),
            "metrics": {m: self.metric_series(m, since=since) for m in metric_names},
            "heatmap": self.heatmap(),
            "network": self.network_graph(),
            "anomalies": self.recent_anomalies(500),
        }
