"""Environment and runtime configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass
from dotenv import load_dotenv

load_dotenv()


def _parse_keys(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(k.strip() for k in raw.split(",") if k.strip())


@dataclass(frozen=True)
class Settings:
    groq_api_keys: tuple[str, ...]
    gemini_api_keys: tuple[str, ...]
    llm_timeout_seconds: float
    host: str
    port: int


def load_settings() -> Settings:
    return Settings(
        groq_api_keys=_parse_keys(os.getenv("GROQ_API_KEYS")),
        gemini_api_keys=_parse_keys(os.getenv("GEMINI_API_KEYS")),
        llm_timeout_seconds=float(os.getenv("LLM_TIMEOUT_SECONDS", "5.0")),
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "8000")),
    )
