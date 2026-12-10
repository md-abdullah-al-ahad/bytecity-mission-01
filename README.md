# Night Watch — Byte City AI Hackathon (Mission 01)

- **Team:** PromptPirates
- **Reference ID:** `RCF27-HACK-HDDPDF`
- **Deployed API:** https://bytecity.abdullahbuilds.dev
- **Health Check:** `GET /health`
- **Members:**
  - Md. Abdullah Al Ahad
  - Shuvo Dip Kar
  - Md Istiak Ahmed Ifti
  - Anup Sarker

## Overview
Night Watch is a real-time banking fraud rule engine service built with FastAPI (`GET /health` and `POST /decide`) that maintains isolated per-session state (`session_id`) across simulated banking nights. When a `SESSION_START` or `RULES_UPDATE` event arrives, the rule compiler turns spoken-English fraud rules into structured condition ASTs using a deterministic Section 1.7 parser first and escalating unfamiliar or novel English phrasing to a batched LLM compiler (`Groq` with `Gemini` failover). All transaction processing — out-of-order `seq` buffering, gap-timeout recovery, idempotency, sliding-window feature calculation, AST rule evaluation, holds, freezes, analyst verdicts, ledger balances, and HTTP 400/409/422 validation — runs in deterministic Python code with zero per-transaction AI calls.

## Tech Stack
- **Language & Package Manager:** Python (`>=3.12`), `uv`
- **Web Framework & ASGI Server:** FastAPI (`>=0.115.0`), Uvicorn (`uvicorn[standard]>=0.34.0`)
- **HTTP Client & Config:** HTTPX (`>=0.28.0`), python-dotenv (`>=1.0.1`)
- **Testing:** Pytest (`>=8.3.0`), Pytest-Asyncio (`>=0.25.0`), and the black-box HTTP suite in `hostile_testcases/`
- **Hosting:** Ubuntu Linux VM + `systemd` (`bytecity.service`) + Caddy (automatic HTTPS)

## AI Models and Tools Used
- **Groq API (`https://api.groq.com/openai/v1/chat/completions`):**
  - Primary model: `openai/gpt-oss-120b` (`reasoning_effort: "low"`, JSON object mode, `temperature: 0`)
  - Secondary fallback model: `openai/gpt-oss-20b` (`reasoning_effort: "low"`, JSON object mode, `temperature: 0`)
- **Google Gemini API (`https://generativelanguage.googleapis.com/v1beta/models/...:generateContent`):**
  - Primary failover model: `gemini-3.5-flash-lite` (`thinkingConfig.thinkingLevel: "MINIMAL"`, `responseMimeType: "application/json"`, `temperature: 0`)
  - Secondary failover model: `gemini-3.5-flash` (`thinkingConfig.thinkingBudget: 0`, `responseMimeType: "application/json"`, `temperature: 0`)
- **Where & How AI Is Called:**
  - Triggered **only** on `SESSION_START` and `RULES_UPDATE` events (`app/ordering.py` -> `app/compiler.py:compile_ruleset`), and only for enabled rules whose `text` is not already in `_RULE_CACHE` and could not be unambiguously compiled by `parse_rule_deterministic`.
  - Every LLM output is validated against the 91-keyword whitelist (`VALID_LLM_FACTS`) in `validate_ast_condition(..., strict_keywords=True)`, with deterministic outcome extraction (`_parse_outcome`) and deterministic parser fallback.
- **AI Coding Assistants Used by the Team:**
  - Antigravity (AI coding assistant used for development, debugging, and test verification)
- **Team Collaboration:**
  - Developed collaboratively via pair programming on a shared workstation/account, so repository commits appear under a single GitHub account.

## Setup
### Prerequisites
- Python `>=3.12`
- `uv` (`https://docs.astral.sh/uv/`)
- `git`

### Install & Configure
```bash
git clone https://github.com/md-abdullah-al-ahad/bytecity-mission-01.git
cd bytecity-mission-01
uv sync
cp .env.example .env
```

Edit `.env` with your environment variables (all LLM keys are optional; the deterministic compiler runs when keys are unset):

| Variable | Purpose |
|---|---|
| `GROQ_API_KEYS` | Comma-separated Groq API keys for primary LLM rule compilation (`app/config.py`) |
| `GEMINI_API_KEYS` | Comma-separated Google Gemini API keys for failover LLM rule compilation (`app/config.py`) |
| `LLM_TIMEOUT_SECONDS` | Total per-compile LLM failover timeout budget in seconds (default `5.0`, capped at `5.5`) |
| `HOST` | Bind host for Uvicorn (default `127.0.0.1`) |
| `PORT` | Bind port for Uvicorn (default `8000`) |

## Run / Verify
Start the service locally on port `8000`:
```bash
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Run the unit test suite (`tests/`):
```bash
uv run pytest
```

### Verify `GET /health`
```bash
curl -s http://127.0.0.1:8000/health
```
Expected response (`200 OK`):
```json
{"status":"ok"}
```

### Example `POST /decide` Request & Response
Request (`SESSION_START` followed by a `SESSION_END` from the contract in `app/main.py` and `tests/test_validation.py`):
```bash
curl -s -X POST http://127.0.0.1:8000/decide \
  -H "Content-Type: application/json" \
  -d '{
    "session_id": "S-014",
    "seq": 1,
    "type": "SESSION_START",
    "ts": "2026-12-10T22:30:00+06:00",
    "received_at": "2026-12-10T22:30:00+06:00",
    "config": {
      "night_start": "2026-12-10T22:30:00+06:00",
      "night_end": "2026-12-11T04:00:00+06:00",
      "hold_capacity_per_hour": 5,
      "gap_timeout_ms": 1500,
      "accounts": [{"account_id": "A-113", "customer_id": "C-113", "balance": 80000}],
      "rules": {
        "version": "R-1",
        "default": {"decision": "APPROVE", "reason": "NONE"},
        "rules": []
      }
    }
  }'
```
Expected response (`200 OK`):
```json
{"decision":"ACK","reason_codes":["NONE"],"matched_rules":[],"actions":[]}
```

## Project Structure
```text
bytecity-mission-01/
├── app/
│   ├── main.py          # FastAPI app factory, GET /health and POST /decide routes
│   ├── config.py        # Environment variable loading via python-dotenv
│   ├── state.py         # Per-session state, account ledger, hold, and compiled rule dataclasses
│   ├── validation.py    # Envelope, schema, timestamp, account, and 400 error validation
│   ├── ordering.py      # Per-session seq ordering, gap timeout, 409 stale/mismatch, idempotency
│   ├── compiler.py      # Deterministic Section 1.7 parser + Groq/Gemini LLM compiler & AST validator
│   ├── features.py      # Built-in facts and 49 sliding-window feature calculators
│   └── engine.py        # Rule AST evaluator, 7-step decision pipeline, holds, freezes, verdicts
├── tests/               # Unit and integration tests (pytest / pytest-asyncio)
├── hostile_testcases/   # Black-box adversarial test nights (H-01..H-12) and HTTP runner
├── pyproject.toml       # Project metadata and dependencies
├── uv.lock              # Locked dependency versions
└── .env.example         # Template for environment variables
```

## Credits
- **FastAPI** — Web framework powering `GET /health` and `POST /decide`
- **Uvicorn (`uvicorn[standard]`)** — ASGI server (`uvloop`, `httptools`) running the FastAPI application
- **HTTPX** — Async HTTP client used for batched Groq and Gemini API requests (and FastAPI test client)
- **python-dotenv** — Loads `.env` environment configuration in `app/config.py`
- **Pytest & Pytest-Asyncio** — Automated unit and async integration testing
- **Groq API & Open-Weight Models (`openai/gpt-oss-120b`, `openai/gpt-oss-20b`)** — Primary LLM inference for compiling unseen spoken-English rules
- **Google Gemini API & Models (`gemini-3.5-flash-lite`, `gemini-3.5-flash`)** — Failover LLM inference for compiling unseen spoken-English rules
- **Night Watch Problem Statement, Rule Language & `Night_Watch_Night_0.json`** — Official RUET CSE Fest 2K27 Byte City Mission 01 specification and practice dataset
- **Ubuntu, `systemd`, and Caddy** — Production Linux OS, process supervisor, and HTTPS reverse proxy serving `https://bytecity.abdullahbuilds.dev`
