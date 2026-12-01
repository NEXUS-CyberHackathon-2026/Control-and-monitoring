# Recover — local integration

Run from project root: `python -m services.recover` (port 8006).
Swagger: http://127.0.0.1:8006/docs
`GET /health` checks the API. `POST /recover` accepts the existing
`NEXUS-starter-kit/contracts/09_recover_request.json` structure and returns
`09_recovery.json` structure. Send a fresh complete snapshot after each change.

The service is stateless and advisory: it does not execute recovery actions.
Reported component health is authoritative; missing affected components,
prerequisites and providers of in-scope services are conservatively degraded.
Unreported unrelated downstream services are not automatically marked failed:
control must provide their actual state, including fallback operation. This
preserves the supplied demo contract. Progress is a component-health score,
not a measured percentage of work completed. `resolved` requires all in-scope
component and service states to be OK; it is not independent proof that the
attacker has been removed. Control must verify that before reporting OK.
Down/isolated components require threat clearance and operator approval before
restart/reconnection; these are advisory instructions, not an enforced approval
protocol. Cycles in impaired service dependencies receive a warning.

Run `python -m pytest -q` from project root. Live control integration, threat
clearance semantics, fallback reporting, non-cyber fault requests and live AI
remain to be agreed/tested. No new dependencies or contract fields are added.
