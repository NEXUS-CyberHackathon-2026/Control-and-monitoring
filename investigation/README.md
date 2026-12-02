# NEXUS — Investigation Microservice

Cyber Hackathon 2026 | Smart Cities | SCE

## Overview

The Investigation Microservice analyzes suspected cyber incidents affecting smart city infrastructure and produces a structured investigation report.

## Main Objectives

- Functional continuity
- Investigation speed
- Investigation accuracy
- Protection of critical emergency services
- Evidence-based decision support

## Architecture

The service follows the NEXUS Hub & Spoke architecture.

Control → Investigation → Control → Containment

Investigation communicates exclusively with Control. It does not directly communicate with other microservices or execute containment actions.

## Features

- Event analysis and deduplication
- Event correlation
- Attack classification
- Possible entry point identification
- Component dependency analysis
- Service impact analysis
- Emergency service assessment
- Severity and heuristic confidence calculation
- Chronological timeline generation
- Structured investigation report

## Technologies

- Python 3.12
- FastAPI
- Uvicorn
- Pydantic
- NetworkX
- Pytest
- Docker

## Installation

Create a virtual environment using Python 3.12 and install the dependencies:

`python -m pip install -r requirements.txt`

## Run the Service

`python -m uvicorn app.main:app --host 0.0.0.0 --port 8004`

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | /health | Service health check |
| POST | /investigate | Execute a complete investigation |
| GET | /docs | Interactive API documentation |
| GET | /openapi.json | OpenAPI specification |

## Input

The service receives an incident containing:

- incident_id
- status
- created_at
- detection
- events

## Output

The investigation report contains:

- incident_id
- attack_type
- entry_point
- severity
- confidence
- affected_components
- at_risk_components
- affected_services
- at_risk_services
- critical_services
- emergency_impact
- available_fallbacks
- dependency_impact
- evidence
- timeline
- limitations
- summary

## HTTP Status Codes

- 200 — Investigation completed
- 422 — Invalid request
- 500 — Internal investigation error

## Run Tests

`python -m pytest tests/ -v`

## Docker

Build:

`docker build -t nexus-investigation .`

Run:

`docker run --rm -p 127.0.0.1:8004:8004 nexus-investigation`

## Limitations

The current implementation is a rule-based MVP.

Confidence scores are heuristic and are not calibrated probabilities.

Attack classifications represent suspected incidents rather than independently verified conclusions.

Configured fallbacks do not guarantee operational availability.

The asset inventory must remain synchronized with the shared smart city infrastructure model.

The service is intended for a controlled hackathon demonstration and is not production-ready.

## Team

NEXUS — Cyber Hackathon 2026, SCE.