"""איסוף כל האירועים הקשורים לרכיב נבדק – לא רק אלה שבהם מזהה הרכיב מופיע ישירות.

לדוגמה, עבור tc-01 נאספים:
- אירועים שבהם tc-01 הוא הרכיב (component_id)
- אירועים שבהם tc-01 הוא ה-actor (יזם פעולה)
- אירועים שבהם tc-01 הוא יעד תקשורת (dst_component / dst_ip ממופה)
- אירועים של רכיבים שכנים בגרף (mgmt-01, prio-01)
- אירועים עם אותה כתובת IP / אותו משתמש
- דיווחים חיצוניים (Waze/משטרה/מד"א) על הרכיבים האלה
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from engine.models import Event, unique
from services.event_utils import destination_of


@dataclass
class CollectedEvents:
    focus: list[str]
    direct: list[Event] = field(default_factory=list)
    as_actor: list[Event] = field(default_factory=list)
    as_target: list[Event] = field(default_factory=list)
    neighbors: dict[str, list[Event]] = field(default_factory=dict)
    shared_ip: list[Event] = field(default_factory=list)
    shared_user: list[Event] = field(default_factory=list)
    external: list[Event] = field(default_factory=list)

    def all_events(self) -> list[Event]:
        pool = self.direct + self.as_actor + self.as_target + self.shared_ip + self.shared_user + self.external
        for evs in self.neighbors.values():
            pool += evs
        by_id = {e.event_id: e for e in pool}
        return sorted(by_id.values(), key=lambda e: (e.time, e.event_id))


class EventIndex:
    """אינדקס של אירועי החלון לפי רכיב, actor, יעד, IP, משתמש ומקור – לחיפוש מהיר."""

    def __init__(self, events: list[Event], graph, external_sources: set[str]):
        self.events = events
        self.graph = graph
        self.external_sources = external_sources
        self.by_component = defaultdict(list)
        self.by_actor = defaultdict(list)
        self.by_target = defaultdict(list)
        self.by_ip = defaultdict(list)
        self.by_user = defaultdict(list)
        self.external: list[Event] = []
        for e in events:
            if e.component_id:
                self.by_component[e.component_id].append(e)
            if e.actor:
                self.by_actor[e.actor].append(e)
            if e.event_type == "NETWORK":
                dst = destination_of(e, graph)
                if dst:
                    self.by_target[dst].append(e)
            for key in ("src_ip", "dst_ip"):
                ip = e.details.get(key)
                if isinstance(ip, str) and ip:
                    self.by_ip[ip].append(e)
            user = e.details.get("user")
            if isinstance(user, str) and user:
                self.by_user[user].append(e)
            if e.source in external_sources:
                self.external.append(e)

    def collect(self, focus: list[str], neighbor_depth: int = 1) -> CollectedEvents:
        """אוסף את כל מה שקשור לרכיבים ב-focus."""
        result = CollectedEvents(focus=list(focus))
        focus_set = set(focus)
        for cid in focus:
            result.direct += self.by_component.get(cid, [])
            result.as_actor += self.by_actor.get(cid, [])
            result.as_target += self.by_target.get(cid, [])
        neighbor_ids = set()
        for cid in focus:
            neighbor_ids |= self.graph.neighbors(cid, neighbor_depth)
        for nid in sorted(neighbor_ids - focus_set):
            evs = self.by_component.get(nid, [])
            if evs:
                result.neighbors[nid] = evs

        # IP ומשתמשים שמופיעים באירועים הישירים → כל שאר האירועים איתם
        ips, users = set(), set()
        for e in result.direct + result.as_actor:
            for key in ("src_ip", "dst_ip"):
                if isinstance(e.details.get(key), str):
                    ips.add(e.details[key])
            if isinstance(e.details.get("user"), str):
                users.add(e.details["user"])
        for cid in focus:
            ip = self.graph.assets.get(cid, {}).get("ip")
            if ip:
                ips.add(ip)
        direct_ids = {e.event_id for e in result.direct + result.as_actor}
        result.shared_ip = [e for ip in sorted(ips) for e in self.by_ip.get(ip, []) if e.event_id not in direct_ids]
        result.shared_user = [e for u in sorted(users) for e in self.by_user.get(u, []) if e.event_id not in direct_ids]

        related = focus_set | neighbor_ids
        result.external = [e for e in self.external if e.component_id in related or e.component_id is None]
        for name in ("direct", "as_actor", "as_target", "shared_ip", "shared_user", "external"):
            setattr(result, name, unique_events(getattr(result, name)))
        return result


def unique_events(events: list[Event]) -> list[Event]:
    ids = unique(e.event_id for e in events)
    by_id = {e.event_id: e for e in events}
    return sorted((by_id[i] for i in ids), key=lambda e: (e.time, e.event_id))
