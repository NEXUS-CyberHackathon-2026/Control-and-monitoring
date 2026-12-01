"""מפת הרכיבים של העיר: מי תלוי במי, מי מתקשר עם מי, מה רגיש ומי מורשה.

נבנית פעם אחת מ-assets.json ומ-rules/policy.yaml, ומשמשת לקריאה בלבד.
משתמשת ב-NetworkX: גרף תלויות מכוון (child → parent) וגרף תקשורת צפויה לא מכוון.
"""
from __future__ import annotations

import json
from pathlib import Path

import networkx as nx


class ComponentGraph:
    def __init__(self, assets: list[dict], policy: dict | None = None):
        policy = policy or {}
        self.assets: dict[str, dict] = {a["component_id"]: a for a in assets}
        self.sensitive = set(policy.get("sensitive_components") or [])
        self.privileged_event_types = set(policy.get("privileged_event_types") or [])
        self.admin_ports = set(policy.get("admin_ports") or [])
        self.extra_authorized = {k: set(v) for k, v in (policy.get("extra_authorized_actors") or {}).items()}

        # גרף תלויות: קשת tc-01 → mgmt-01 אומרת "tc-01 תלוי ב-mgmt-01"
        self.dependency = nx.DiGraph()
        # גרף תקשורת צפויה (לא מכוון): כל תלות היא גם קשר תקשורת מותר
        self.communication = nx.Graph()
        for cid, asset in self.assets.items():
            self.dependency.add_node(cid, **asset)
            self.communication.add_node(cid)
        for cid, asset in self.assets.items():
            for parent in asset.get("depends_on") or []:
                self.dependency.add_edge(cid, parent)
                self.communication.add_edge(cid, parent)
        for a, b in policy.get("extra_expected_links") or []:
            self.communication.add_edge(a, b)

        self._by_ip = {a["ip"]: cid for cid, a in self.assets.items() if a.get("ip")}

    @classmethod
    def from_file(cls, assets_path: Path, policy: dict | None = None) -> "ComponentGraph":
        with open(assets_path, encoding="utf-8") as fh:
            return cls(json.load(fh), policy)

    # ---------- מידע על רכיב ----------
    def exists(self, cid: str | None) -> bool:
        return cid is not None and cid in self.assets

    def type_of(self, cid: str | None) -> str | None:
        return self.assets.get(cid, {}).get("type") if cid else None

    def zone_of(self, cid: str | None) -> str | None:
        return self.assets.get(cid, {}).get("zone") if cid else None

    def services_of(self, cid: str | None) -> list[str]:
        return list(self.assets.get(cid, {}).get("services") or []) if cid else []

    def depends_on(self, cid: str | None) -> list[str]:
        return list(self.assets.get(cid, {}).get("depends_on") or []) if cid else []

    def component_by_ip(self, ip: str | None) -> str | None:
        return self._by_ip.get(ip) if ip else None

    def is_sensitive(self, cid: str | None) -> bool:
        return cid in self.sensitive

    # ---------- קשרים ----------
    def is_expected_link(self, a: str | None, b: str | None) -> bool:
        """האם תקשורת בין a ל-b צפויה לפי depends_on/מדיניות."""
        return self.exists(a) and self.exists(b) and self.communication.has_edge(a, b)

    def is_authorized(self, actor: str | None, target: str | None) -> bool:
        """האם actor מורשה לבצע פעולה מנהלית על target.

        מורשה = target תלוי ב-actor (למשל mgmt-01 מנהל את tc-01), או הוגדר ידנית במדיניות.
        """
        if not actor or not target:
            return False
        return actor in self.depends_on(target) or actor in self.extra_authorized.get(target, set())

    def neighbors(self, cid: str | None, depth: int = 1) -> set[str]:
        """רכיבים שקשורים ל-cid עד מרחק depth בגרף התקשורת (בלי cid עצמו)."""
        if not self.exists(cid):
            return set()
        reach = nx.single_source_shortest_path_length(self.communication, cid, cutoff=depth)
        return set(reach) - {cid}

    def dependents(self, cid: str | None) -> set[str]:
        """כל הרכיבים שתלויים ב-cid, גם בעקיפין (prio-01 → tc-01 → mgmt-01)."""
        if not self.exists(cid):
            return set()
        return set(nx.ancestors(self.dependency, cid))
