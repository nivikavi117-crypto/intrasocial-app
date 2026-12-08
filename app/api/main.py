"""FastAPI application entrypoint and exception handlers."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import auth, integrations, messages, posts, users
from app.config import get_settings
from app.database import init_db
from app.security.decorators import SecurityError


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Initialize SQLite schema on API startup."""
    init_db(get_settings().db_path)
    yield


def create_app() -> FastAPI:
    """Build and configure the FastAPI application."""
    app = FastAPI(
        title="IntraSocial LAN API",
        version="1.0.0",
        description="LAN-based internal social media & E2EE messaging REST API.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(SecurityError)
    async def security_error_handler(_: Request, exc: SecurityError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"detail": str(exc)})

    @app.exception_handler(ValueError)
    async def value_error_handler(_: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.get("/health", tags=["system"])
    async def health() -> dict:
        return {"status": "ok", "service": "intrasocial-api"}

    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(posts.router)
    app.include_router(messages.router)
    app.include_router(integrations.router)
    return app


app = create_app()
