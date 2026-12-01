from typing import Any

import httpx


class ServiceIntegrationError(RuntimeError):
    pass


class BaseServiceClient:
    def __init__(self, base_url: str | None, timeout_seconds: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/") if base_url else None
        self.timeout_seconds = timeout_seconds

    async def post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        if self.base_url is None:
            raise ServiceIntegrationError(f"Service URL is not configured for {path}")
        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                response = await client.post(f"{self.base_url}/{path.lstrip('/')}", json=payload)
                response.raise_for_status()
                result = response.json()
        except httpx.HTTPError as exc:
            raise ServiceIntegrationError(f"Request to {self.base_url} failed: {exc}") from exc
        except ValueError as exc:
            raise ServiceIntegrationError(f"Service at {self.base_url} returned invalid JSON") from exc
        if not isinstance(result, dict):
            raise ServiceIntegrationError(f"Service at {self.base_url} returned an invalid response")
        return result
