# Byte City Mission 01 — Night Watch API

Real-time fraud rule engine service for Byte City (RUET CSE Fest 2K27 AI Hackathon, Mission 01).

## Tech Stack
- **Language / Runtime:** Python 3.12 (`uv` package manager)
- **Web Framework:** FastAPI + Uvicorn (single-process async ASGI)
- **HTTP Client:** HTTPX
- **Testing:** Pytest + Pytest-Asyncio
- **Hosting / TLS:** Ubuntu 24.04 (Azure `Standard_B2s`) + `systemd` + Caddy (automatic HTTPS)

## Setup & Run Locally

```bash
# Install dependencies
uv sync

# Configure environment variables (optional LLM keys)
cp .env.example .env

# Run locally
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000

# Run tests
uv run pytest
```

## Endpoints
- `GET /health` -> `200 {"status": "ok"}`
- `POST /decide` -> *(to be implemented)*

## Project Layout
- `app/main.py` — FastAPI application entrypoint and routes
- `app/config.py` — Environment configuration
- `app/state.py` — Per-session state structures
- `app/validation.py` — Request schema and contract error validation
- `app/ordering.py` — Out-of-order sequencing, gap timeout, and idempotency
- `app/compiler.py` — Spoken-English ruleset compiler
- `app/features.py` — Built-in facts and sliding-window feature calculators
- `app/engine.py` — Rule evaluator, decision pipeline, and ledger mechanics
- `tests/` — Automated contract and integration tests

## Open-Source Libraries & Credits
- FastAPI, Starlette, Pydantic, Uvicorn, HTTPX, python-dotenv, Pytest, Caddy

## AI Coding Assistants Disclosure
- Antigravity (Google DeepMind) used for project scaffolding, development assistance, and verification.
