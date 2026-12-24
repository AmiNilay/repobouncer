"""FastAPI application factory with security middleware."""
from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from repobouncer import __version__
from repobouncer.server.audit import RedactingFilter
from repobouncer.server.db import Base, make_engine, make_session_factory
from repobouncer.server.github.api import GitHubClient
from repobouncer.server.github.jobs import JobRunner, ThreadJobRunner, default_scanner_factory
from repobouncer.server.monitor import Monitor
from repobouncer.server.routers import auth, dashboard, repos, scans
from repobouncer.server.routers import github as github_router
from repobouncer.server.security import RateLimiter
from repobouncer.server.settings import Settings

logger = logging.getLogger("repobouncer.server")
for _name in ("repobouncer.server", "repobouncer.server.audit"):
    logging.getLogger(_name).addFilter(RedactingFilter())

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cross-Origin-Resource-Policy": "same-origin",
}
# The dashboard (static SPA) needs scripts/styles from its own origin; the API itself serves no active content.
DASHBOARD_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


class _TooLarge(Exception):
    pass


class BodyLimitMiddleware:
    """Reject oversized request bodies (declared or streamed) with 413 before they are parsed."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared and declared.isdigit() and int(declared) > self.max_bytes:
            await self._reject(send)
            return
        seen = 0
        started = False

        async def limited_receive() -> Message:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.max_bytes:
                    raise _TooLarge
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _TooLarge:
            if not started:
                await self._reject(send)

    @staticmethod
    async def _reject(send: Send) -> None:
        body = b'{"error":"payload_too_large"}'
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


def _mount_dashboard(app: FastAPI, root: Path) -> None:
    """Serve the built SPA: hashed assets from /assets, index.html for any other non-API route."""
    root = root.resolve()
    index = root / "index.html"
    if not index.is_file():
        logger.warning("dashboard_dir %s has no index.html; dashboard not served", root)
        return
    if (root / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=root / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str) -> FileResponse:
        if path.startswith(("api/", "assets/")) or path in ("api", "assets"):
            raise StarletteHTTPException(404, "Not found")
        return FileResponse(index, headers={"Cache-Control": "no-store"})  # never a user-supplied filesystem path


def create_app(
    settings: Settings | None = None,
    session_factory: sessionmaker[Session] | None = None,
    *,
    create_tables: bool = True,
    enable_docs: bool = False,
    github_transport: object | None = None,
    job_runner: JobRunner | None = None,
    scanner_factory: object | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = None
    if session_factory is None:
        engine = make_engine(settings.database_url)
        session_factory = make_session_factory(engine)
    if create_tables:
        Base.metadata.create_all(session_factory.kw["bind"])

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        app.state.monitor.start()  # no-op unless REPOBOUNCER_MONITOR_INTERVAL_HOURS > 0
        yield
        app.state.monitor.stop()
        app.state.github_client.close()
        if hasattr(app.state.job_runner, "shutdown"):
            app.state.job_runner.shutdown()
        if engine is not None:
            engine.dispose()

    app = FastAPI(
        title="RepoBouncer API", version=__version__, lifespan=lifespan,
        docs_url="/docs" if enable_docs else None, redoc_url=None, openapi_url="/openapi.json" if enable_docs else None,
    )
    app.state.settings = settings
    app.state.session_factory = session_factory
    app.state.login_limiter = RateLimiter(settings.login_attempts_per_minute)
    app.state.login_ip_limiter = RateLimiter(settings.login_attempts_per_minute * 5)
    app.state.upload_limiter = RateLimiter(settings.uploads_per_minute)
    app.state.global_limiter = RateLimiter(settings.requests_per_minute)
    app.state.github_client = GitHubClient(settings, transport=github_transport)  # type: ignore[arg-type]
    app.state.job_runner = job_runner or ThreadJobRunner(settings.job_workers)
    app.state.deliveries_in_flight = set()  # webhook deliveries whose scan is queued or running
    app.state.scanner_factory = scanner_factory or default_scanner_factory
    app.state.monitor = Monitor(session_factory, settings, app.state.github_client, app.state.scanner_factory,
                                app.state.job_runner)

    if settings.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=list(settings.cors_origins), allow_credentials=False,
                           allow_methods=["GET", "POST", "DELETE"], allow_headers=["Authorization", "Content-Type"])

    @app.middleware("http")
    async def harden(request: Request, call_next):  # type: ignore[no-untyped-def]
        from repobouncer.server.deps import client_ip

        request_id = uuid.uuid4().hex[:12]
        request.state.request_id = request_id
        allowed, retry = app.state.global_limiter.check(client_ip(request))
        if not allowed:
            response = JSONResponse({"error": "rate_limited"}, status_code=429, headers={"Retry-After": str(retry)})
        else:
            try:
                response = await call_next(request)
            except Exception:
                logger.exception("unhandled error request_id=%s path=%s", request_id, request.url.path)
                response = JSONResponse({"error": "internal_error", "request_id": request_id}, status_code=500)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if not request.url.path.startswith(("/api", "/healthz", "/readyz")):
            response.headers["Content-Security-Policy"] = DASHBOARD_CSP
            if request.url.path.startswith("/assets/"):
                response.headers["Cache-Control"] = "public, max-age=31536000, immutable"  # hashed filenames
        response.headers["X-Request-ID"] = request_id
        return response

    app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # Do not echo submitted values (they may contain passwords or secrets): only location + message.
        details = [{"loc": [str(p) for p in e.get("loc", [])], "msg": str(e.get("msg", ""))} for e in exc.errors()]
        return JSONResponse({"error": "validation_error", "details": details[:20]}, status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse({"error": exc.detail if isinstance(exc.detail, str) else "error"},
                            status_code=exc.status_code, headers=getattr(exc, "headers", None))

    @app.get("/readyz", include_in_schema=False)
    def readyz() -> JSONResponse:
        """Readiness: the database answers. Never exposes error details."""
        try:
            with session_factory() as db:
                db.execute(text("SELECT 1"))
        except Exception:
            logger.exception("readiness check failed")
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return JSONResponse({"status": "ready"})

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    for module in (auth, repos, scans, dashboard, github_router):
        app.include_router(module.router)
    if settings.dashboard_dir:
        _mount_dashboard(app, Path(settings.dashboard_dir))
    return app
