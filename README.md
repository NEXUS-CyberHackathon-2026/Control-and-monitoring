# Control and Monitoring

FastAPI orchestration service for the NEXUS microservices. It ingests raw records, coordinates parsing and detection, routes attacks to investigation and containment, routes faults to recovery, and broadcasts status updates to the UI.

## Run locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Set the downstream service URLs in `.env`, then start the control service:

```powershell
uvicorn app.main:app --reload
```

Interactive OpenAPI documentation is available at `/docs`.

## Orchestration API

- `GET /health` — control-service health check.
- `POST /ingest` — ingest one raw record or a batch. Each record contains `source`, timezone-aware `received_at`, and `raw`.
- `GET /incidents` and `GET /incidents/{incident_id}` — inspect active and completed incidents.
- `POST /approve` — approve a containment option with `incident_id`, `option_id`, and `approved_by`. No generator action is sent before explicit approval.
- `POST /recover` — retry recovery for an incident using `incident_id`.
- `WS /ws` — receive event, detection, incident, investigation, options, action, recovery, and component-status updates in the `{type, incident_id, time, data}` envelope.

Supported `source` values are `city_system`, `police`, `mda`, and `waze`. Batch requests are JSON arrays of records using the same shape:

```json
{
  "source": "city_system",
  "received_at": "2026-01-15T10:00:00Z",
  "raw": {
    "message": "Example raw record"
  }
}
```

## Downstream services

Configure `PARSER_SERVICE_URL`, `DETECT_SERVICE_URL`, `INVESTIGATE_SERVICE_URL`, `CONTAIN_SERVICE_URL`, `RECOVER_SERVICE_URL`, and `GENERATOR_SERVICE_URL` in `.env`. The control service calls the documented service paths; `SERVICE_TIMEOUT_SECONDS` sets the HTTP timeout. `ASSETS_FILE`, `DETECTION_WINDOW_MINUTES`, and `RECOVERY_ATTEMPT_LIMIT` configure component metadata and orchestration behavior. Missing URLs and invalid downstream responses fail explicitly.

`POST /api/v1/events`, `/api/v1/incidents`, and `/api/v1/approvals` remain available for the original control-and-monitoring API.

## Operational notes

State is currently process-local and in-memory; it is lost on restart and is not shared across workers. Use a durable database and shared state before production deployment. Add authentication, authorization, transport security, and audit retention before exposing the API beyond a trusted development environment.

## Tests

```powershell
pytest
```
