"""FastAPI entrypoint for Night Watch."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.compiler import compile_ruleset
from app.ordering import NightWatchCoordinator, RulesetCompiler
from app.validation import ValidationError, parse_json_object


def create_app(ruleset_compiler: RulesetCompiler | None = None) -> FastAPI:
    application = FastAPI(title="Night Watch API", redirect_slashes=False)
    coordinator = NightWatchCoordinator(ruleset_compiler=ruleset_compiler or compile_ruleset)
    application.state.coordinator = coordinator

    @application.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @application.post("/decide")
    async def decide(request: Request) -> JSONResponse:
        raw_body = await request.body()
        try:
            payload = parse_json_object(raw_body)
            status_code, body = await coordinator.handle_event(payload)
            return JSONResponse(status_code=status_code, content=body)
        except ValidationError as exc:
            return JSONResponse(status_code=exc.status_code, content={"error": exc.code})

    return application


app = create_app()
