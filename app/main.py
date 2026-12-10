from fastapi import FastAPI

app = FastAPI(title="Night Watch API", redirect_slashes=False)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}
