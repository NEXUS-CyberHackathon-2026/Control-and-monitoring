"""
גרף תלויות הפוך + DFS איטרטיבי לרכיב הבלימה.

כיוון הקשת: אם B תלוי ב-A (A מופיע ב-depends_on של B), שומרים קשת A -> B.
כך מכל רכיב מגיעים ישירות לרכיבים שתלויים בו, וזה מה שבלימה צריכה:
"אם נבודד את A, את מי זה עלול לגרור?"

סיבוכיות (V = רכיבים, E = תלויות):
  בנייה: זמן O(V+E), זיכרון O(V+E)
  DFS:   זמן O(V+E), זיכרון נוסף O(V)
         (צומת מסומן כ"ביקרנו" כבר כשהוא נדחף למחסנית, לכן כל צומת נדחף פעם אחת)

לא נקבעים כאן חוקים עסקיים: fallback מוחזר כמו שהוא מ-assets.json, בלי פרשנות.
"""
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger("contain.graph")


class UnknownComponentError(KeyError):
    """מזהה רכיב שלא קיים ב-assets.json."""


class GraphBuildError(ValueError):
    """מבנה לא תקין ב-assets.json (למשל depends_on שאינו רשימת מחרוזות)."""


@dataclass(frozen=True)
class ComponentInfo:
    component_id: str
    services: tuple[str, ...]
    fallback: str | None          # הערך הגולמי מ-assets.json; None אם השדה לא קיים


@dataclass(frozen=True)
class ImpactReport:
    """
    תוצאת ניתוח השפעה של רכיב מקור.

    potentially_affected: כל מי שתלוי במקור, ישירות או בעקיפין (לפי הגרף בלבד).
    confirmed_affected:   מתוכם, אלה שדווחו כנפגעים בפועל (למשל affected_components מהמחקר).
    observed_outside_graph: דווחו כנפגעים אבל לא נגישים מהמקור בגרף.
    תלות לא אומרת שהשירות נופל, ולכן ההפרדה.
    """
    source: str
    direct: tuple[str, ...]
    indirect: tuple[str, ...]
    confirmed_affected: tuple[str, ...]
    unconfirmed: tuple[str, ...]
    observed_outside_graph: tuple[str, ...]
    components: Mapping[str, ComponentInfo]

    @property
    def potentially_affected(self) -> tuple[str, ...]:
        return self.direct + self.indirect


class DependencyGraph:
    def __init__(self, assets: Mapping[str, Mapping[str, Any]]) -> None:
        """בונה את הגרף פעם אחת. assets הוא מילון component_id -> רכיב (כמו שמחזיר load_assets)."""
        self._assets: dict[str, Mapping[str, Any]] = dict(assets)
        self._dependents: dict[str, list[str]] = {cid: [] for cid in self._assets}
        # תלויות ברכיב שלא קיים: נרשמות ומדולגות, כדי שהשירות לא ייפול בגללן
        self.invalid_dependencies: list[tuple[str, str]] = []

        for component_id, asset in self._assets.items():
            depends_on = asset.get("depends_on", [])
            if not isinstance(depends_on, list) or not all(isinstance(d, str) for d in depends_on):
                raise GraphBuildError(f"{component_id}: depends_on must be a list of strings")
            for dependency in dict.fromkeys(depends_on):  # מסיר כפילויות, שומר סדר
                if dependency not in self._dependents:
                    self.invalid_dependencies.append((component_id, dependency))
                    logger.warning("%s depends on unknown component %s, skipped",
                                   component_id, dependency)
                    continue
                self._dependents[dependency].append(component_id)

    # ---------- גישה בסיסית ----------
    def __len__(self) -> int:
        return len(self._assets)

    def __contains__(self, component_id: object) -> bool:
        return component_id in self._assets

    def _require(self, component_id: str) -> None:
        if component_id not in self._assets:
            raise UnknownComponentError(component_id)

    def direct_dependents(self, component_id: str) -> tuple[str, ...]:
        """רכיבים שתלויים ישירות ברכיב."""
        self._require(component_id)
        return tuple(d for d in self._dependents[component_id] if d != component_id)

    def component_info(self, component_id: str) -> ComponentInfo:
        """שירותים ו-fallback של רכיב, כמו שהם ב-assets.json."""
        self._require(component_id)
        asset = self._assets[component_id]
        return ComponentInfo(
            component_id=component_id,
            services=tuple(asset.get("services", [])),
            fallback=asset.get("fallback"),
        )

    # ---------- DFS ----------
    def find_dependents(self, component_id: str) -> tuple[str, ...]:
        """
        DFS איטרטיבי: כל הרכיבים שתלויים ברכיב, ישירות או בעקיפין.
        בלי המקור עצמו (גם אם יש מעגל שחוזר אליו) ובלי כפילויות.
        """
        self._require(component_id)
        visited: set[str] = {component_id}
        stack: list[str] = [component_id]
        found: list[str] = []
        while stack:
            current = stack.pop()
            # הפוך, כדי שהשכן הראשון ברשימה ייצא ראשון מהמחסנית
            for neighbor in reversed(self._dependents[current]):
                if neighbor not in visited:
                    visited.add(neighbor)
                    found.append(neighbor)
                    stack.append(neighbor)
        return tuple(found)

    def analyze_impact(
        self, component_id: str, observed_affected: Iterable[str] = ()
    ) -> ImpactReport:
        """
        ניתוח השפעה: מי עלול להיות מושפע מהמקור, ומי מהם נפגע בפועל.
        observed_affected הוא קלט חיצוני (למשל ממצאי המחקר). כאן לא מנחשים פגיעה.
        """
        reachable = self.find_dependents(component_id)
        direct_set = set(self.direct_dependents(component_id))
        observed = set(observed_affected)
        unknown_observed = sorted(observed - self._assets.keys())
        if unknown_observed:
            raise UnknownComponentError(unknown_observed)

        reachable_set = set(reachable)
        return ImpactReport(
            source=component_id,
            direct=tuple(c for c in reachable if c in direct_set),
            indirect=tuple(c for c in reachable if c not in direct_set),
            confirmed_affected=tuple(c for c in reachable if c in observed),
            unconfirmed=tuple(c for c in reachable if c not in observed),
            observed_outside_graph=tuple(sorted(observed - reachable_set - {component_id})),
            components={c: self.component_info(c) for c in reachable},
        )
