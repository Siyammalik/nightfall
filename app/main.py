"""NIGHTFALL application entry point: FastAPI app, static frontend and startup tasks."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import runner
from .api import router
from .config import APP_NAME, APP_VERSION, STATIC_DIR
from .database import SessionLocal, init_db
from .seed import seed_all


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        seed_all(db)
    finally:
        db.close()
    runner.recover_interrupted()
    yield


app = FastAPI(
    title=f"{APP_NAME} - Authentication Security Assessment Lab",
    description="Local synthetic Instagram-style authentication lab with an automated credential attack simulation engine.",
    version=APP_VERSION,
    lifespan=lifespan,
)

app.include_router(router, prefix="/api")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(status_code=204)


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=False)
