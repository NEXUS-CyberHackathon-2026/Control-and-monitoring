"""
הלוגיקה של ההתאוששות, מופרדת מה-endpoints.

השלבים:
  1. מיפוי רכיב -> שירותים מתוך assets.json
  2. מצב כל רכיב מתוך component_status (ורכיב של שירות שנפגע ולא דווח = degraded)
  3. מצב כל שירות = הרכיב הגרוע ביותר שלו (isolated נחשב down)
  4. סדר עדיפויות לפי המדיניות, ושירות פגוע שתלוי בשירות פגוע אחר בא אחריו
  5. next_step לכל שירות
  6. progress_pct = ממוצע ציוני הרכיבים שדווחו; overall = resolved כשהכל תקין

השירות לא שומר מצב: הבקרה שולחת בקשה חדשה אחרי כל שינוי, עד resolved.
"""
from typing import Any

from services.common.schemas import RecoverRequest
from services.recover.policy import RecoverPolicy


class RecoverService:
    def __init__(self, assets: dict[str, dict[str, Any]], recovery_contract: dict[str, Any],
                 policy: RecoverPolicy | None = None) -> None:
        self.assets = assets                          # component_id -> רכיב
        self.policy = policy or RecoverPolicy()
        # סדר המפתחות נלקח מהחוזה, כדי שהפלט ייראה בדיוק כמו 09_recovery.json
        self._top_keys = list(recovery_contract)
        services = recovery_contract.get("services") or [{}]
        self._service_keys = list(services[0]) or ["service", "status", "priority", "next_step"]
        self._service_index = self._map_services(assets)

    # ---------- 1. מיפוי ----------
    @staticmethod
    def _map_services(assets: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
        """שירות -> רשימת הרכיבים שמספקים אותו (לפי הסדר ב-assets.json)."""
        index: dict[str, list[str]] = {}
        for component_id, asset in assets.items():
            for service in asset.get("services", []):
                index.setdefault(service, []).append(component_id)
        return index

    # ---------- 2-3. מצבים ----------
    def _component_statuses(self, request: RecoverRequest) -> dict[str, str]:
        statuses = {item.component_id: item.status for item in request.component_status}
        relevant = {request.investigation.entry_point, *request.investigation.affected_components}
        relevant.update(a.target for a in request.applied_actions if a.applied)
        for service in request.investigation.affected_services:
            relevant.update(self._service_index.get(service, []))
        for component_id in sorted(relevant):
            statuses.setdefault(component_id, self.policy.unreported_affected_status)
        # Include prerequisites and missing providers of in-scope services.
        # Reported health is authoritative; do not infer failure of unrelated services.
        pending = list(statuses)
        seen: set[str] = set()
        while pending:
            component_id = pending.pop()
            if component_id in seen:
                continue
            seen.add(component_id)
            asset = self.assets.get(component_id, {})
            related = list(asset.get("depends_on", []))
            for service in asset.get("services", []):
                related.extend(self._service_index.get(service, []))
            for related_id in related:
                if related_id not in self.assets:
                    continue
                statuses.setdefault(related_id, self.policy.unreported_affected_status)
                if related_id not in seen:
                    pending.append(related_id)
        return statuses

    def _worst(self, statuses: list[str]) -> str:
        worst = max(statuses, key=lambda s: self.policy.status_rank[s])
        return "down" if worst == "isolated" else worst

    def _service_status(self, service: str, statuses: dict[str, str]) -> str:
        known = [statuses[c] for c in self._service_index.get(service, []) if c in statuses]
        return self._worst(known) if known else self.policy.unreported_affected_status

    def _relevant_services(self, request: RecoverRequest, statuses: dict[str, str]) -> set[str]:
        """שירותים שנפגעו לפי המחקר + שירותים של רכיבים שדווחו."""
        relevant = set(request.investigation.affected_services)
        for component_id in statuses:
            relevant.update(self.assets.get(component_id, {}).get("services", []))
        return relevant

    # ---------- 4. עדיפויות ----------
    def _depends_on_services(self, service: str, statuses: dict[str, str]) -> set[str]:
        """שירותים שהרכיבים של service תלויים בהם (טרנזיטיבית, DFS)."""
        result: set[str] = set()
        stack = [d for c in self._service_index.get(service, []) if c in statuses
                 for d in self.assets[c].get("depends_on", [])]
        seen: set[str] = set()
        while stack:
            component_id = stack.pop()
            if component_id in seen or component_id not in self.assets:
                continue
            seen.add(component_id)
            result.update(self.assets[component_id].get("services", []))
            stack.extend(self.assets[component_id].get("depends_on", []))
        result.discard(service)
        return result

    def _order(self, services: set[str], service_status: dict[str, str],
               statuses: dict[str, str]) -> tuple[list[str], set[str]]:
        # Kahn: prerequisites of impaired services precede them; stable policy tie-break.
        import heapq
        order = {name: i for i, name in enumerate(self.policy.service_order)}
        def key(service: str) -> tuple[int, str]:
            return (order.get(service, len(order)), service)
        successors = {s: set() for s in services}
        indegree = dict.fromkeys(services, 0)
        for service in sorted(services):
            if service_status[service] == "ok":
                continue
            for dep in self._depends_on_services(service, statuses):
                if dep in services and service_status[dep] != "ok":
                    successors[dep].add(service)
                    indegree[service] += 1
        ready = [key(s) for s in services if indegree[s] == 0]
        heapq.heapify(ready)
        result = []
        while ready:
            _, service = heapq.heappop(ready)
            result.append(service)
            for child in sorted(successors[service]):
                indegree[child] -= 1
                if indegree[child] == 0:
                    heapq.heappush(ready, key(child))
        # Cycles cannot have a valid topological order; use a deterministic fallback.
        remaining = services - set(result)
        return result + sorted(remaining, key=key), remaining

    # ---------- 5. next_step ----------
    def _next_step(self, service: str, status: str, statuses: dict[str, str],
                   applied: dict[str, str]) -> str:
        if status == "ok":
            return self.policy.ok_step.get(service, f"לוודא ש-{service} ממשיך לעבוד")
        template = self.policy.fix_step.get(service, "לבדוק ולשחזר את {c}")
        steps = []
        for component_id in self._service_index.get(service, []):
            component_status = statuses.get(component_id)
            if component_status in (None, "ok"):
                continue
            if component_id in applied and component_status == "degraded":
                step = self.policy.verify_step.format(action=applied[component_id], c=component_id)
            else:
                step = template.format(c=component_id)
                if component_status == "isolated":
                    step = f"לוודא שהאיום הוסר ולקבל אישור לפני חיבור מחדש של {component_id}; " + step
                elif component_status == "down":
                    step = (f"לוודא שהאיום הוסר ולקבל אישור לפני הפעלה מחדש של {component_id}; "
                            + self.policy.restart_prefix.format(c=component_id) + step)
            steps.append(step)
        return "; ".join(steps) or template.format(c=", ".join(self._service_index.get(service, [])))

    # ---------- 6. התקדמות ----------
    def _progress(self, statuses: dict[str, str]) -> int:
        if not statuses:
            return 0
        score = sum(self.policy.status_score[s] for s in statuses.values())
        return round(100 * score / len(statuses))

    # ---------- הכל ביחד ----------
    def plan_recovery(self, request: RecoverRequest) -> dict[str, Any]:
        statuses = self._component_statuses(request)
        services = self._relevant_services(request, statuses)
        service_status = {s: self._service_status(s, statuses) for s in services}
        # פעולות שחזור שכבר בוצעו בהצלחה, לפי רכיב
        applied = {a.target: a.action for a in request.applied_actions
                   if a.applied and a.action in ("restore_config", "reset_credentials")}

        rows = []
        ordered, blocked = self._order(services, service_status, statuses)
        for priority, service in enumerate(ordered, 1):
            row = {
                "service": service,
                "status": service_status[service],
                "priority": priority,
                "next_step": self._next_step(service, service_status[service], statuses, applied),
            }
            if service in blocked:
                row["next_step"] = "לבדוק תלות מעגלית או חסומה לפני השיקום; " + row["next_step"]
            rows.append({k: row[k] for k in self._service_keys if k in row}
                        | {k: v for k, v in row.items() if k not in self._service_keys})

        progress = self._progress(statuses)
        all_ok = bool(statuses) and all(s == "ok" for s in statuses.values()) and all(
            s == "ok" for s in service_status.values())
        result = {
            "incident_id": request.incident_id,
            "overall": "resolved" if all_ok else "recovering",
            "progress_pct": 100 if all_ok else min(progress, 99),
            "services": rows,
        }
        return {k: result[k] for k in self._top_keys if k in result} | {
            k: v for k, v in result.items() if k not in self._top_keys}
