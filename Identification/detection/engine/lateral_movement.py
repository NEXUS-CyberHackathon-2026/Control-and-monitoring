"""מנגנון 1: זיהוי תנועה רוחבית (Lateral Movement).

מזהה ניסיון של תוקף לעבור מרכיב אחד לרכיבים נוספים. עובד על אירועי NETWORK.
עיקרון: תקשורת חדשה לבדה היא suspicious – לא מתקפה. מה שהופך אותה לחזקה:
יעד רגיש בלי הרשאה, סריקה, חסימות חוזרות או רצף קפיצות.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from engine.models import EngineResult, Event, Kind, make_finding
from services.event_utils import as_number, destination_of, find_burst, lower_str, source_of

ENGINE = "lateral_movement"


@dataclass
class Flow:
    """תקשורת אחת: מאיפה, לאן, באיזה פורט ומה התוצאה."""
    event: Event
    src: str
    dst: str
    port: int | None
    result: str | None

    @property
    def time(self):
        return self.event.time


class LateralMovementDetector:
    def __init__(self, graph, baseline, config: dict):
        self.graph = graph
        self.baseline = baseline
        self.cfg = config

    # ------------------------------------------------------------------
    def run(self, events: list[Event]) -> EngineResult:
        result = EngineResult(ENGINE)
        network = [e for e in events if e.event_type == "NETWORK"]
        if not network:
            result.notes.append("אין אירועי NETWORK בחלון")
            return result

        flows, no_dst = [], 0
        for e in network:
            src, dst = source_of(e), destination_of(e, self.graph)
            if not src or not dst:
                no_dst += 1
                continue
            port = as_number(e.details.get("dst_port"))
            flows.append(Flow(e, src, dst, int(port) if port is not None else None,
                              lower_str(e.details.get("result"))))
        if no_dst:
            result.skipped.append(f"{no_dst} אירועי NETWORK ללא מקור/יעד (dst_component/dst_ip) – "
                                  "לא נבדקו יעדים חדשים, ריבוי יעדים ורצף מעבר עבורם")
        if not flows:
            return result

        self._new_and_sensitive(flows, result)
        self._denied(flows, result)
        self._fan_out(flows, result)
        self._port_scan(flows, result)
        self._chains(flows, result)
        return result

    # ------------------------------------------------------------------
    def _comp(self, node: str) -> list[str]:
        """רק רכיבים מ-assets נכנסים לרשימת components (IP לא ממופה – רק בהסבר)."""
        return [node] if self.graph.exists(node) else []

    def _is_known(self, src: str, dst: str) -> bool:
        known = self.baseline.known(src, "known_links") or set()
        return dst in known or self.graph.is_expected_link(src, dst)

    def _new_and_sensitive(self, flows: list[Flow], result: EngineResult) -> None:
        result.checks_run += ["new_destination", "sensitive_access"]
        pairs: dict[tuple, list[Flow]] = defaultdict(list)
        for f in flows:
            if not self._is_known(f.src, f.dst):
                pairs[(f.src, f.dst)].append(f)
        for (src, dst), group in pairs.items():
            events = [f.event for f in group]
            sensitive = self.graph.exists(dst) and self.graph.is_sensitive(dst) \
                and not self.graph.is_authorized(src, dst)
            if sensitive:
                c = self.cfg["sensitive_access"]
                result.findings.append(make_finding(
                    ENGINE, "sensitive_access", Kind.ATTACK_INDICATOR, "unauthorized_sensitive_access",
                    c["weight"], events,
                    f"{src} ניגש לרכיב הרגיש {dst} בלי הרשאה ובלי היסטוריית תקשורת ({len(events)} פעמים)",
                    components=self._comp(src) + self._comp(dst), actor=src))
                continue
            c = self.cfg["new_destination"]
            weight = c["weight"]
            zones = (self.graph.zone_of(src), self.graph.zone_of(dst))
            crossing = all(zones) and zones[0] != zones[1]
            if crossing:
                weight += c["zone_crossing_bonus"]
            text = f"{src} מתקשר עם יעד חדש {dst.replace('ip:', '')} שלא ב-depends_on ולא בהיסטוריה"
            if crossing:
                text += f" (מעבר בין zone {zones[0]} ל-zone {zones[1]})"
            result.findings.append(make_finding(
                ENGINE, "new_destination", Kind.SUSPICIOUS, "new_destination", weight, events, text,
                components=self._comp(src) + self._comp(dst), actor=src))

    def _denied(self, flows: list[Flow], result: EngineResult) -> None:
        c = self.cfg["denied_access"]
        if all(f.result is None for f in flows):
            result.skipped.append("אין שדה result באירועי NETWORK – לא נבדקו ניסיונות גישה שנחסמו")
            return
        result.checks_run.append("denied_access")
        denied = set(c["denied_results"])
        pairs: dict[tuple, list[Flow]] = defaultdict(list)
        for f in flows:
            if f.result in denied:
                pairs[(f.src, f.dst)].append(f)
        for (src, dst), group in pairs.items():
            hit = find_burst(group, c["window_seconds"], c["threshold"])
            if hit:
                burst, _ = hit
                result.findings.append(make_finding(
                    ENGINE, "denied_access", Kind.ATTACK_INDICATOR, "repeated_denied_access", c["weight"],
                    [f.event for f in burst],
                    f"{len(burst)} ניסיונות גישה של {src} ל-{dst.replace('ip:', '')} נחסמו",
                    components=self._comp(src) + self._comp(dst), actor=src))

    def _fan_out(self, flows: list[Flow], result: EngineResult) -> None:
        c = self.cfg["fan_out"]
        result.checks_run.append("fan_out")
        by_src: dict[str, list[Flow]] = defaultdict(list)
        for f in flows:
            by_src[f.src].append(f)
        for src, group in by_src.items():
            hit = find_burst(group, c["window_seconds"], c["threshold"], distinct=lambda f: f.dst)
            if hit:
                burst, _ = hit
                dsts = sorted({f.dst.replace("ip:", "") for f in burst})
                result.findings.append(make_finding(
                    ENGINE, "fan_out", Kind.SUSPICIOUS, "fan_out", c["weight"], [f.event for f in burst],
                    f"{src} ניגש ל-{len(dsts)} יעדים שונים בתוך {c['window_seconds']} שניות: {', '.join(dsts)}",
                    components=self._comp(src) + [d for f in burst for d in self._comp(f.dst)], actor=src))

    def _port_scan(self, flows: list[Flow], result: EngineResult) -> None:
        c = self.cfg["port_scan"]
        with_port = [f for f in flows if f.port is not None]
        if not with_port:
            result.skipped.append("אין dst_port באירועי NETWORK – סריקת פורטים לא נבדקה")
            return
        result.checks_run.append("port_scan")
        pairs: dict[tuple, list[Flow]] = defaultdict(list)
        for f in with_port:
            pairs[(f.src, f.dst)].append(f)
        for (src, dst), group in pairs.items():
            hit = find_burst(group, c["window_seconds"], c["threshold"], distinct=lambda f: f.port)
            if hit:
                burst, _ = hit
                ports = sorted({f.port for f in burst})
                result.findings.append(make_finding(
                    ENGINE, "port_scan", Kind.ATTACK_INDICATOR, "port_scan", c["weight"], [f.event for f in burst],
                    f"סריקת פורטים: {src} ניסה {len(ports)} פורטים שונים ב-{dst.replace('ip:', '')}",
                    components=self._comp(src) + self._comp(dst), actor=src))

    def _chains(self, flows: list[Flow], result: EngineResult) -> None:
        """רצף A→B→C: B מתחיל לתקשר זמן קצר אחרי שקיבל תקשורת."""
        c = self.cfg["lateral_chain"]
        result.checks_run.append("lateral_chain")
        admin_ports = self.graph.admin_ports
        denied = set(self.cfg["denied_access"]["denied_results"])

        def suspicious(f: Flow) -> bool:
            return (not self._is_known(f.src, f.dst)) or f.port in admin_ports or f.result in denied

        ordered = sorted(flows, key=lambda f: f.time)
        chains: dict[tuple, list[Flow]] = {}
        for start in ordered:
            path = [start]
            while len(path) < 6:
                last = path[-1]
                visited = {path[0].src} | {f.dst for f in path}
                nxt = next((f for f in ordered if f.src == last.dst and f.dst not in visited
                            and 0 <= (f.time - last.time).total_seconds() <= c["max_gap_seconds"]), None)
                if nxt is None:
                    break
                path.append(nxt)
            nodes = tuple([path[0].src] + [f.dst for f in path])
            if len(path) >= c["min_hops"] and any(suspicious(f) for f in path):
                chains[nodes] = path
        # מסירים רצפים שהם חלק מרצף ארוך יותר
        keep = [n for n in chains if not any(n != m and _is_subpath(n, m) for m in chains)]
        for nodes in keep:
            path = chains[nodes]
            pretty = " → ".join(n.replace("ip:", "") for n in nodes)
            reasons = sorted({"יעד לא צפוי" if not self._is_known(f.src, f.dst) else
                              f"פורט ניהול {f.port}" if f.port in admin_ports else "גישה שנחסמה"
                              for f in path if suspicious(f)})
            result.findings.append(make_finding(
                ENGINE, "lateral_chain", Kind.ATTACK_INDICATOR, "lateral_chain", c["weight"],
                [f.event for f in path], f"רצף מעבר בין רכיבים: {pretty} ({', '.join(reasons)})",
                components=[n for node in nodes for n in self._comp(node)], actor=nodes[0]))


def _is_subpath(short: tuple, long: tuple) -> bool:
    n = len(short)
    return any(long[i:i + n] == short for i in range(len(long) - n + 1))
