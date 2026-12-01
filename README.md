# Control and Monitoring

A FastAPI service for collecting events, tracking incidents, and recording human approval decisions for response actions.

## Run locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload
```

The API is available under `/api/v1`; interactive OpenAPI documentation is at `/docs`.

## API overview

- `GET /api/v1/health` — liveness check.
- `POST /api/v1/events` — ingest an event (`source`, optional `occurred_at`, and `payload`).
- `GET /api/v1/events` and `GET /api/v1/events/{event_id}` — retrieve ingested events.
- `POST /api/v1/incidents` — create an incident and optionally link existing event IDs.
- `GET /api/v1/incidents` and `GET /api/v1/incidents/{incident_id}` — retrieve incidents.
- `POST /api/v1/approvals` — request human review for a `contain` or `recover` action.
- `PATCH /api/v1/approvals/{approval_id}` — record an `approved` or `rejected` decision and reviewer.
- `WS /api/v1/ws` — receive `event.ingested` notifications.

For example, an event request body:

```json
{
  "source": "sensor-1",
  "payload": {
    "message": "Example event"
  }
}
```

## Service integrations and operational notes

The parser, detection, investigation, containment, and recovery HTTP clients are available under `app/clients`. Configure their base URLs and `SERVICE_TIMEOUT_SECONDS` using the variables in `.env.example`; `create_clients()` builds clients from those settings. The clients fail explicitly when unconfigured or when a downstream call fails. The current API does not automatically invoke those services or execute containment/recovery; approval records are workflow/audit data only.

The initial state manager is process-local and in-memory. Data is lost when the process restarts and is not shared across workers; use a durable database before production deployment. Add authentication, authorization, transport security, and audit retention before exposing the API beyond a trusted development environment.

## Tests

```powershell
pytest
```
