"""QuantShield Control Platform API.

Single FastAPI application that exposes the control plane for all QuantShield
modules and (in development) serves the built administrative dashboard.
"""

from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from .config import get_settings
from .db import SessionLocal, apply_migrations, create_all
from .routers import (
    access,
    agents,
    alerts,
    audit,
    auth,
    backups,
    dashboard,
    devices,
    events,
    files,
    gateways,
    keys,
    policies,
    system,
    users,
)
from .seed import bootstrap

settings = get_settings()
logger = logging.getLogger("quantshield.api")


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        # CSP frame-ancestors supersedes X-Frame-Options in current browsers, so
        # the legacy header is only emitted when explicitly configured.
        response.headers.setdefault("Content-Security-Policy", f"frame-ancestors {settings.frame_ancestors}")
        if settings.frame_options:
            response.headers.setdefault("X-Frame-Options", settings.frame_options)
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        return response


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.run_migrations:
        apply_migrations()
    else:
        create_all()
    with SessionLocal() as db:
        summary = bootstrap(db)
        logger.info("bootstrap complete: %s", {k: v for k, v in summary.items() if k != "gateway_api_key"})
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="QuantShield Control Platform",
        version="0.9.0",
        description=(
            "Enterprise post-quantum security and resilience platform: RootTrust, IdentityGuard, AccessGuard, "
            "QuantumGuard, DataGuard, ThreatGuard and RecoveryGuard."
        ),
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_origin_regex=r"https://([a-z0-9-]+\.)*(e2b\.app|e2b\.dev)",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["Content-Disposition"],
    )

    for module in (
        auth,
        users,
        devices,
        policies,
        access,
        keys,
        files,
        events,
        alerts,
        gateways,
        agents,
        backups,
        audit,
        dashboard,
        system,
    ):
        app.include_router(module.router)
    app.include_router(gateways.machine)

    @app.middleware("http")
    async def timing_middleware(request: Request, call_next):
        started = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Process-Time-Ms"] = f"{(time.perf_counter() - started) * 1000:.1f}"
        return response

    @app.get("/api/health", tags=["system"])
    def health() -> dict[str, Any]:
        return {"status": "ok", "service": "quantshield-control-plane", "version": "0.9.0"}

    @app.exception_handler(Exception)
    async def unhandled_exception(request: Request, exc: Exception):  # pragma: no cover - safety net
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    _mount_frontend(app)
    return app


def _mount_frontend(app: FastAPI) -> None:
    if not settings.serve_frontend:
        return
    dist = Path(settings.frontend_dist).resolve()
    index = dist / "index.html"
    if not index.exists():
        logger.warning("frontend build not found at %s; API-only mode", dist)
        return

    assets = dist / "assets"
    if assets.exists():
        app.mount("/assets", StaticFiles(directory=assets), name="assets")

    @app.get("/", include_in_schema=False)
    def dashboard_index() -> FileResponse:
        return FileResponse(index)

    @app.get("/{full_path:path}", include_in_schema=False)
    def dashboard_spa(full_path: str) -> FileResponse:
        candidate = dist / full_path
        if full_path and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(index)

    logger.info("serving dashboard build from %s", dist)


app = create_app()
