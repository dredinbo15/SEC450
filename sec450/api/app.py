"""HTTPS query endpoint (REQ-05, REQ-09, DD-10, DD-12).

Every /v1 request passes through one middleware that authenticates the key,
applies the rate limit, runs the handler, and writes a hash-chained audit
entry. If the audit entry cannot be written the client gets a 500 with no data.
"""
from __future__ import annotations

import json
import logging
import re
import time
import uuid
from collections.abc import Iterator

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Receive, Scope, Send

from .. import hashchain
from ..config import Config
from ..db import Connection, Pool, init_db
from ..keys import lookup_key
from ..timeutil import Clock, iso
from .audit import write_audit
from .query import QueryError, parse_query, query_clusters, query_events, query_logs, query_reports
from .ratelimit import RateLimiter
from .testing import install as install_testing_interface

log = logging.getLogger(__name__)

SYSTEM_PREFIX = "/system"


class SystemAlias:
    """Serve every endpoint under /system as well (/system/test/setup, /system/v1/events, ...),
    so testers can use https://<host>/system as the system's base URL, beside /tester."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            path = scope["path"]
            if path == SYSTEM_PREFIX or path.startswith(SYSTEM_PREFIX + "/"):
                raw = scope.get("raw_path") or path.encode()
                scope = {**scope, "path": path[len(SYSTEM_PREFIX):] or "/",
                         "raw_path": raw[len(SYSTEM_PREFIX):] or b"/"}
        await self.app(scope, receive, send)


def create_app(cfg: Config, clock: Clock | None = None) -> FastAPI:
    clock = clock or Clock()
    limiter = RateLimiter(cfg.api.rate_limit_per_minute, clock)
    # Requests without a valid key, per connecting peer (behind the tunnel: one shared bucket).
    anonymous_limiter = RateLimiter(cfg.api.anonymous_rate_limit_per_minute, clock)
    pool = Pool(cfg.database)
    with pool.connection() as conn:
        init_db(conn)

    app = FastAPI(title="SEC450 log analysis API", docs_url=None, redoc_url=None, openapi_url=None)

    def get_conn() -> Iterator[Connection]:
        with pool.connection() as conn:
            yield conn

    def _authenticate(request: Request) -> str | None:
        auth = request.headers.get("authorization", "")
        key = auth[7:].strip() if auth.lower().startswith("bearer ") else request.headers.get("x-api-key")
        if not key:
            return None
        with pool.connection() as conn:
            return lookup_key(conn, key)

    def _audit(key_id: str | None, request: Request, status: int, count: int) -> None:
        with pool.connection() as conn:
            write_audit(conn, iso(clock.now()), key_id, request.method, request.url.path,
                        dict(request.query_params.multi_items()), status, count)

    @app.middleware("http")
    async def security(request: Request, call_next):
        if not request.url.path.startswith("/v1/"):
            return await call_next(request)
        # request_id ties this request's log lines together and is returned to the
        # client in X-Request-ID, so a user can quote it when reporting a problem.
        request_id = uuid.uuid4().hex[:16]
        started = time.monotonic()
        response = await _secured(request, call_next)
        response.headers["X-Request-ID"] = request_id
        log.info("%s %s -> %d", request.method, request.url.path, response.status_code,
                 extra={"request_id": request_id, "key_id": getattr(request.state, "key_id", None),
                        "status_code": response.status_code,
                        "duration_ms": round((time.monotonic() - started) * 1000, 1)})
        return response

    async def _secured(request: Request, call_next):
        """Checks run in order: API key -> rate limit (per key, or per peer without a valid key)
        -> handler (validation, query) -> audit. Every outcome, 401 and 429 included, is audited."""
        key_id = await run_in_threadpool(_authenticate, request)
        request.state.key_id = key_id   # the key's id only; the key itself is never stored or logged
        if key_id is None:
            peer = request.client.host if request.client else "unknown"
            if (retry_after := anonymous_limiter.check(f"anonymous:{peer}")) is not None:
                response = JSONResponse({"error": "rate limit exceeded"}, status_code=429,
                                        headers={"Retry-After": str(retry_after)})
            else:
                response = JSONResponse({"error": "missing, invalid or revoked API key"}, status_code=401,
                                        headers={"WWW-Authenticate": "Bearer"})
        elif (retry_after := limiter.check(key_id)) is not None:
            response = JSONResponse({"error": "rate limit exceeded"}, status_code=429,
                                    headers={"Retry-After": str(retry_after)})
        else:
            request.state.result_count = 0
            try:
                response = await call_next(request)
            except Exception:
                log.exception("unhandled error serving %s", request.url.path)
                response = JSONResponse({"error": "internal error"}, status_code=500)
        count = getattr(request.state, "result_count", 0) if response.status_code == 200 else 0
        try:
            await run_in_threadpool(_audit, key_id, request, response.status_code, count)
        except Exception:
            log.exception("audit write failed; failing closed")
            return JSONResponse({"error": "audit log unavailable"}, status_code=500)
        return response

    @app.exception_handler(QueryError)
    async def bad_query(_: Request, exc: QueryError) -> JSONResponse:
        return JSONResponse({"error": str(exc)}, status_code=400)

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/v1/events")
    def events(request: Request, conn: Connection = Depends(get_conn)) -> dict:
        result = query_events(conn, parse_query(request.query_params, cfg.api, clock.now()))
        request.state.result_count = result["count"]
        return result

    @app.get("/v1/logs")
    def logs(request: Request, conn: Connection = Depends(get_conn)) -> dict:
        result = query_logs(conn, parse_query(request.query_params, cfg.api, clock.now()))
        request.state.result_count = result["count"]
        return result

    @app.get("/v1/clusters")
    def clusters(request: Request, conn: Connection = Depends(get_conn)) -> dict:
        result = query_clusters(conn, parse_query(request.query_params, cfg.api, clock.now()))
        request.state.result_count = result["count"]
        return result

    @app.get("/v1/reports")
    def reports(request: Request, conn: Connection = Depends(get_conn)) -> dict:
        result = query_reports(conn, parse_query(request.query_params, cfg.api, clock.now()))
        request.state.result_count = result["count"]
        return result

    @app.get("/v1/reports/{report_id}", response_model=None)
    def report_by_id(report_id: str, request: Request,
                     conn: Connection = Depends(get_conn)) -> dict | JSONResponse:
        # report_id is taken as text and checked here, so a bad id gets our 400 error
        # body (REQ-05) rather than FastAPI's default 422.
        if request.query_params:
            raise QueryError("this endpoint takes no parameters")
        if not re.fullmatch(r"[1-9][0-9]{0,17}", report_id):
            raise QueryError("report id must be a positive integer")
        row = conn.execute("SELECT report_id, cluster_id, generated_at, body_json FROM report WHERE report_id = %s",
                           (int(report_id),)).fetchone()
        if row is None:
            return JSONResponse({"error": "report not found"}, status_code=404)
        request.state.result_count = 1
        return {"report_id": row["report_id"], "cluster_id": row["cluster_id"],
                "generated_at": row["generated_at"], "body": json.loads(row["body_json"])}

    @app.get("/v1/integrity")
    def integrity(request: Request, conn: Connection = Depends(get_conn)) -> dict:
        if request.query_params:
            raise QueryError("this endpoint takes no parameters")
        request.state.result_count = 1
        return {"batches": hashchain.verify_batches(conn), "audit": hashchain.verify_audit(conn)}

    install_testing_interface(app, cfg)
    # Added last, so it runs first: the security middleware and the router see /v1/... and
    # /test/... whichever base URL the client used.
    app.add_middleware(SystemAlias)
    return app
