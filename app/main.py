"""Point d'entrée FastAPI de l'application AttestaCam."""
from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.core.config import get_settings
from app.core.errors import register_exception_handlers
from app.repositories.db import get_conn, init_db
from app.routes.api_v1 import router as v1_router
from app.services.seed import ensure_demo_seed

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    init_db(settings.db_file)
    if settings.demo_mode:
        ensure_demo_seed(settings.db_file)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="AttestaCam API",
        version="1.0.0",
        description="Scellement cryptographique Ed25519/CBOR et vérification hors-ligne des titres académiques et professionnels.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list or ["*"],
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-API-Key"],
    )
    register_exception_handlers(app)
    app.include_router(v1_router)

    @app.get("/health")
    def health() -> dict:
        with get_conn(settings.db_file) as conn:
            conn.execute("SELECT 1").fetchone()
        return {"status": "ok", "service": "attestacam", "demo_mode": settings.demo_mode}

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app


app = create_app()
