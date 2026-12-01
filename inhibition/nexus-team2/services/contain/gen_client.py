"""
לקוח למחולל: POST /gen/action עם גוף לפי 08_action.json.

dry_run=True (ברירת המחדל, וכך main.py יוצר אותו): לא נשלחת שום בקשה, רק שורת לוג.
הקוד של השליחה האמיתית מוכן, אבל לא מופעל עד שיסוכם מנגנון האישור עם הבקרה.

סיווג כשלים (GenClientError.outcome):
  "failed"  = בטוח שהבקשה לא הגיעה למחולל או שהוא דחה אותה לפני ביצוע:
              אין חיבור, timeout בהתחברות, אין חיבור פנוי, HTTP 4xx (חוץ מ-408/409).
  "unknown" = ייתכן שהמחולל ביצע: timeout בקריאה/כתיבה, חיבור שנפל באמצע, HTTP 5xx/408/409,
              תשובה 2xx שאי אפשר לקרוא או שלא תואמת (JSON, מודל, action_id, target).
לא מניחים ששגיאת תקשורת אומרת שהפעולה לא בוצעה.
"""
import logging
from typing import Literal

import httpx
from pydantic import ValidationError

from services.common.schemas import Action
from services.contain.models import ActionResult

logger = logging.getLogger("contain.gen_client")

FailureOutcome = Literal["failed", "unknown"]


class GenClientError(RuntimeError):
    """שליחה למחולל נכשלה. outcome אומר אם בטוח שלא בוצע (failed) או שלא ידוע (unknown)."""

    def __init__(self, message: str, outcome: FailureOutcome = "unknown") -> None:
        super().__init__(message)
        self.outcome: FailureOutcome = outcome


class GenClient:
    def __init__(self, gen_url: str, dry_run: bool = True, timeout_sec: float = 5.0,
                 http_client: httpx.Client | None = None) -> None:
        self.action_url = f"{gen_url.rstrip('/')}/gen/action"
        self.dry_run = dry_run
        self.timeout_sec = timeout_sec
        self._http_client = http_client   # בבדיקות: לקוח עם MockTransport, בלי רשת

    def _post(self, payload: dict) -> httpx.Response:
        if self._http_client is not None:
            return self._http_client.post(self.action_url, json=payload, timeout=self.timeout_sec)
        with httpx.Client(timeout=self.timeout_sec) as client:
            return client.post(self.action_url, json=payload)

    def send_action(self, action: Action) -> ActionResult | None:
        """
        שולח פעולה למחולל. ב-dry_run מחזיר None ולא שולח.
        אחרת מחזיר ActionResult מאומת (applied יכול להיות true או false),
        או זורק GenClientError עם outcome.
        """
        payload = action.model_dump()
        if self.dry_run:
            logger.info("DRY RUN, not sent to %s: %s", self.action_url, payload)
            return None

        name = action.action_id
        try:
            response = self._post(payload)
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as error:
            raise GenClientError(f"{name}: not delivered ({type(error).__name__})", "failed") from error
        except httpx.TimeoutException as error:
            raise GenClientError(f"{name}: timeout after sending ({type(error).__name__})",
                                 "unknown") from error
        except httpx.TransportError as error:
            raise GenClientError(f"{name}: connection lost ({type(error).__name__})", "unknown") from error

        status = response.status_code
        if status >= 400:
            outcome: FailureOutcome = "failed" if status < 500 and status not in (408, 409) else "unknown"
            raise GenClientError(f"{name}: HTTP {status}", outcome)

        try:
            result = ActionResult.model_validate(response.json())
        except (ValueError, ValidationError) as error:
            raise GenClientError(f"{name}: unreadable answer: {error}", "unknown") from error

        if result.action_id != action.action_id:
            raise GenClientError(
                f"{name}: generator answered for action_id {result.action_id}", "unknown")
        if result.target != action.target:
            raise GenClientError(
                f"{name}: generator answered for target {result.target}, expected {action.target}",
                "unknown")
        return result
