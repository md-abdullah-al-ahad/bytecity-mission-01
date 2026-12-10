# Byte City Mission 01 — Night Watch API

Real-time fraud rule engine service for RUET CSE Fest 2K27 AI Hackathon (Mission 01: Night Watch).

## Architecture & Tech Stack
- **Runtime:** Python 3.13 (`uv`)
- **API Framework:** FastAPI + Uvicorn (single-process async ASGI with `uvloop` and `httptools`)
- **Rule Compilation:** Hybrid deterministic Section 1.7 parser + batched LLM fallback (Groq `openai/gpt-oss-120b` / `20b` and Gemini `gemini-3.5-flash-lite` / `3.5-flash`) with strict Keyword Table validation and per-rule-text caching
- **Testing:** Pytest, Pytest-Asyncio, and black-box HTTP adversarial suite (`hostile_testcases/`)
- **Deployment:** Ubuntu 24.04 + `systemd` + Caddy (HTTPS)

## Endpoints
- `GET /health` — Health readiness check (`200 {"status": "ok"}`)
- `POST /decide` — Synchronous event validation, per-session sequence ordering, gap-timeout recovery, idempotent replay, sliding-window feature computation, rule evaluation, and ledger state updates

## Setup & Run Locally

```bash
# Install dependencies
uv sync

# Configure environment variables (optional LLM keys)
cp .env.example .env

# Run locally
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000

# Run unit tests
uv run pytest

# Run black-box hostile suite against a running server
python3 hostile_testcases/run_hostile_tests.py --url http://127.0.0.1:8000
```

## Project Layout
- `app/main.py` — FastAPI application entrypoint and routes
- `app/config.py` — Environment configuration
- `app/state.py` — Isolated per-session state models
- `app/validation.py` — Envelope, schema, and field validation
- `app/ordering.py` — Per-session `seq` ordering, gap timeout, stale rejection, and idempotency
- `app/compiler.py` — Spoken-English ruleset compiler and Keyword Table validator
- `app/features.py` — Built-in facts and sliding-window feature calculators
- `app/engine.py` — Rule evaluator, 7-step decision pipeline, holds, freezes, and ledger mechanics
- `tests/` — Unit and contract tests
- `hostile_testcases/` — Black-box adversarial night scenarios and HTTP test runner

## Development Workflow & Credits
- **Team Collaboration:** Developed collaboratively via pair programming on a shared workstation, so repository commits are authored under a single GitHub account.
- **Open-Source Libraries:** FastAPI, Starlette, Pydantic, Uvicorn, HTTPX, python-dotenv, Pytest, Caddy.
