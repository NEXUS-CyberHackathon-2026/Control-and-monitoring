from typing import Any

import httpx

from app.clients.base_client import BaseServiceClient, ServiceIntegrationError


class DetectClient(BaseServiceClient):
    async def detect(self, event: dict[str, Any]) -> dict[str, Any]:
        return await self.post("/detect", event)

    async def detect_full(self, request: dict[str, Any]) -> dict[str, Any]:
        """B1: POST /detect/full → {"detection": <חוזה>, "analysis": <דוח מלא>}.

        שירות זיהוי ישן בלי /detect/full (404) → נופלים ל-/detect, והניתוח המלא חסר (analysis=None).
        """
        if self.base_url is None:
            raise ServiceIntegrationError("Service URL is not configured for /detect/full")
        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                response = await client.post(f"{self.base_url}/detect/full", json=request)
        except httpx.HTTPError as exc:
            raise ServiceIntegrationError(f"Request to {self.base_url} failed: {exc}") from exc
        if response.status_code in (404, 405):
            return {"detection": await self.detect(request), "analysis": None}
        try:
            response.raise_for_status()
            result = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise ServiceIntegrationError(f"Detection service returned an invalid response: {exc}") from exc
        if not isinstance(result, dict) or not isinstance(result.get("detection"), dict):
            raise ServiceIntegrationError("Detection service returned an invalid /detect/full response")
        return result
