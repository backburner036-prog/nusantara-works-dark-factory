# Exposure — Stage 1

The backend service that tracks which software an organization's deployments run,
which published advisories that software is exposed to, and which upgrades to make
each day with the maintenance time available.

## Build and run

```
docker build -t exposure-stage1 ./stage-1
docker run -d -p 8080:8080 -e PORT=8080 exposure-stage1
```

The service listens on port `8080` (or whatever port is given via `-e PORT=<port>`
and mapped). `GET /health` returns `200` once the service is ready.

## API Overview

| Endpoint | Method | Caller | Description |
|---|---|---|---|
| `/health` | GET | none | readiness probe |
| `/_test/reset` | POST | none | replace all state |
| `/_test/export` | GET | none | export state as JSON |
| `/_test/import` | POST | none | restore state from a prior export |
| `/tokens` | POST | ops | give a caller a new token |
| `/releases` | POST | feed | publish a release |
| `/advisories` | POST | feed | publish an advisory |
| `/advisories/{id}/exploited` | POST | feed | flag an advisory exploited |
| `/advisories/{id}` | GET | ops | read an advisory |
| `/deployments/{id}/scans` | POST | scanner | report a deployment's packages |
| `/deployments/{id}` | GET | team (own) / ops | read a deployment |
| `/deployments/{id}/changes` | POST | ops | change criticality or windows |
| `/exposures` | GET | team (own) / ops | list open exposures |
| `/plans` | POST | ops | make a patch plan |
| `/summary` | GET | ops | fleet summary |

All non-`/_test/`, non-`/health` endpoints require
`Authorization: Bearer <token>` (401 `unauthenticated` if missing/unknown,
403 `forbidden` if the caller may not make the call).

All state-changing `POST` endpoints (except `/_test/*`) **require** an
`Idempotency-Key` header (1–200 chars). The header is mandatory on:
`/releases`, `/advisories`, `/advisories/{id}/exploited`,
`/deployments/{id}/scans`, `/deployments/{id}/changes`, `/tokens`, `/plans`.
Missing or invalid key → `422 validation_failed`. The key is scoped to the
caller and path; resending the same key with the same body replays the
cached response. Reusing a key with a different body or path is
`409 idempotency_key_reuse`.

Every state-changing request carries a `day` (integer ≥ 0); a day lower than the
highest accepted day is refused with `409 stale_time`.

## Files

- `Dockerfile` — image definition
- `app/main.py` — all service code (models, logic, endpoints)
- `app/start.sh` — container entrypoint, reads `PORT`

## Storage

State is persisted to `/data/state.json` on every mutation, so it survives a
container restart, including an unclean one.

## Local development

```
pip install fastapi uvicorn python-multipart
uvicorn app.main:app --port 8080
```
