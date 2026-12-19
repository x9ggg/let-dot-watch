"""Single-process FastAPI application wiring DB, Pipeline, Poller, Auth UI, and MCP.

Endpoints (SPEC §2, §3, §6):
- ``GET /healthz``: Liveness/readiness check (Docker HEALTHCHECK, HTTP 200).
- ``POST /api/ingest``: Direct priority-0 share submission protected strictly by
  ``ingest.key`` (isolated from ``mcp.key``).
- ``POST /api/login/sessions``: Private-IP + ``mcp.key`` protected helper endpoint
  for ``let-dot-watch login <platform>`` to mint one-time 10-min temporary login links.
- ``/login/*``: Zero-Token temporary web QR / OAuth login UI from ``let_dot_watch.auth``.
- ``/mcp/`` (with ``/mcp`` -> HTTP 307): Stateless Streamable-HTTP MCP server
  (5 tools + MCP Events) protected strictly by ``mcp.key``.
- Leaves ``/.well-known/*`` untouched (no catch-all route).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import time
from collections.abc import AsyncIterator, Callable, Mapping
from typing import Any, Literal, cast

import structlog
from fastapi import FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from let_dot_watch import __version__
from let_dot_watch.auth.manager import AuthManager, create_auth_router, is_allowed_client_ip
from let_dot_watch.config import SecretStore, Settings, configure_logging
from let_dot_watch.db import Database
from let_dot_watch.mcp.delivery import HttpWebhookSender, OutboxDeliveryWorker, WebhookSender
from let_dot_watch.mcp.events import EventsService
from let_dot_watch.mcp.server import (
    ApiKeyPrincipal,
    KeyResolver,
    extract_api_key,
    make_static_key_resolver,
    mount_mcp,
)
from let_dot_watch.mcp.tools import FrameProvider, ToolContext
from let_dot_watch.media.asr import ASRBackend, ASRUnavailableError
from let_dot_watch.net_guard import NetGuardError
from let_dot_watch.pipeline import Pipeline, PipelineFrameProvider, default_adapters
from let_dot_watch.sources.base import (
    InvalidSourceURLError,
    Platform,
    SourceAdapter,
    UnsupportedCollectionError,
)
from let_dot_watch.sources.poller import CollectionPoller

log = structlog.get_logger(__name__)


class IngestRequest(BaseModel):
    """JSON body accepted by ``POST /api/ingest``."""

    model_config = ConfigDict(extra="ignore")

    url: str | None = Field(default=None, min_length=1, max_length=8192)
    text: str | None = Field(default=None, min_length=1, max_length=8192)


class LoginSessionCreateRequest(BaseModel):
    """JSON body accepted by ``POST /api/login/sessions``."""

    model_config = ConfigDict(extra="forbid")

    platform: Literal["youtube", "bilibili", "xhs", "douyin"]
    base_url: str | None = Field(default=None, max_length=1024)


def _build_mcp_key_resolver(
    secret_store: SecretStore,
    extra_keys: Mapping[str, ApiKeyPrincipal] | None = None,
    *,
    clock: Callable[[], float] | None = None,
) -> KeyResolver:
    extra_resolver = (
        make_static_key_resolver("", extra_keys=dict(extra_keys), clock=clock)
        if extra_keys
        else None
    )

    def _resolve(candidate: str) -> ApiKeyPrincipal | None:
        if secret_store.verify_mcp_key(candidate):
            return ApiKeyPrincipal(
                key_id=secret_store.get_mcp_key_id(),
                permissions=frozenset({"read", "write", "events"}),
            )
        if extra_resolver is not None:
            return extra_resolver(candidate)
        return None

    return _resolve


def create_app(
    settings: Settings | None = None,
    *,
    clock: Callable[[], float] | None = None,
    adapters: Mapping[str, SourceAdapter] | None = None,
    asr_backend: ASRBackend | None = None,
    webhook_sender: WebhookSender | None = None,
    frame_provider: FrameProvider | None = None,
    extra_mcp_keys: Mapping[str, ApiKeyPrincipal] | None = None,
    start_pipeline: bool = True,
) -> FastAPI:
    """Construct and wire the single-process ``let-dot-watch`` FastAPI application."""
    cfg = settings if settings is not None else Settings.from_env()
    configure_logging(cfg.log_level)
    cfg.ensure_dirs()

    secret_store = SecretStore(cfg.secrets_dir)
    secret_store.ensure_keys()

    time_fn: Callable[[], float] = clock or time.time
    db = Database(cfg.db_path, clock=time_fn)

    resolved_adapters: dict[str, SourceAdapter] = (
        dict(adapters) if adapters is not None else default_adapters()
    )

    resolved_webhook_sender: WebhookSender = (
        webhook_sender
        if webhook_sender is not None
        else HttpWebhookSender(allow_fake_ip=cfg.allow_fake_ip_proxy)
    )

    delivery_worker = OutboxDeliveryWorker(
        db,
        decrypt_field=secret_store.decrypt_field,
        sender=resolved_webhook_sender,
        clock=time_fn,
        sweep_interval_sec=float(cfg.outbox_sweep_interval_sec),
    )

    pipeline = Pipeline(
        cfg,
        db,
        secret_store,
        adapters=resolved_adapters,
        asr_backend=asr_backend,
        delivery_worker=delivery_worker,
        clock=time_fn,
    )

    events_service = EventsService(
        db,
        encrypt_field=secret_store.encrypt_field,
        sender=resolved_webhook_sender,
        clock=time_fn,
    )

    async def _on_poller_enqueued(_item_id: int) -> None:
        pipeline.wake_fast_lane()

    typed_adapters = cast(Mapping[Platform, SourceAdapter], resolved_adapters)
    poller = CollectionPoller(
        db=db,
        settings=cfg,
        secret_store=secret_store,
        adapters=typed_adapters,
        clock=time_fn,
        on_item_enqueued=_on_poller_enqueued,
    )

    auth_manager = AuthManager(
        settings=cfg,
        secret_store=secret_store,
        db=db,
        clock=time_fn,
    )

    delivery_stop = asyncio.Event()

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await db.init()

        if cfg.enable_asr_warmup:
            try:
                await asyncio.to_thread(pipeline.asr_backend.warm_up)
                log.info("app.asr_warmed_up")
            except ASRUnavailableError as exc:
                log.warning("app.asr_warmup_skipped", reason=str(exc))

        await pipeline.recover()
        auth_manager.start_reaper()

        if start_pipeline:
            pipeline.start()

        delivery_task: asyncio.Task[None] | None = None
        if cfg.enable_delivery:
            delivery_stop.clear()
            delivery_task = asyncio.create_task(
                delivery_worker.run_forever(delivery_stop),
                name="let-dot-watch-outbox-delivery",
            )

        if cfg.enable_poller:
            poller.start()

        log.info(
            "app.started",
            version=__version__,
            sqlite_version=db.sqlite_version,
            journal_mode=db.journal_mode,
            poller=cfg.enable_poller,
            delivery=cfg.enable_delivery,
        )
        try:
            yield
        finally:
            if cfg.enable_poller:
                await poller.stop()
            if delivery_task is not None:
                delivery_stop.set()
                delivery_worker.wake()
                delivery_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await delivery_task
            await pipeline.stop()
            await auth_manager.close_all()
            await db.close()
            log.info("app.stopped")

    app = FastAPI(
        title="let-dot-watch",
        version=__version__,
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.secret_store = secret_store
    app.state.db = db
    app.state.pipeline = pipeline
    app.state.delivery_worker = delivery_worker
    app.state.events_service = events_service
    app.state.poller = poller
    app.state.auth_manager = auth_manager

    instance_id = hashlib.sha256(
        f"let-dot-watch:{cfg.data_dir.resolve()}".encode()
    ).hexdigest()[:16]

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "let-dot-watch",
            "instance_id": instance_id,
            "version": __version__,
            "sqlite_version": db.sqlite_version,
            "journal_mode": db.journal_mode,
            "asr_ready": pipeline.asr_backend.is_ready(),
            "active_login_sessions": auth_manager.active_session_count,
            "active_login_browsers": auth_manager.active_browser_count,
        }

    @app.post("/api/ingest")
    async def api_ingest(
        payload: IngestRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        """Direct priority-0 share ingestion strictly guarded by ``ingest.key``."""
        token = extract_api_key(request)
        if not token or not secret_store.verify_ingest_key(token):
            raise HTTPException(
                status_code=401,
                detail="Valid ingest.key required via Authorization: Bearer or X-API-Key",
                headers={"WWW-Authenticate": 'Bearer realm="let-dot-watch-ingest"'},
            )

        raw_input = (payload.url or payload.text or "").strip()
        if not raw_input:
            raise HTTPException(status_code=400, detail="Request body must contain non-empty 'url'")

        try:
            result = await pipeline.submit_share(raw_input)
        except (InvalidSourceURLError, UnsupportedCollectionError, NetGuardError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

        response.status_code = 200 if result.status == "ready" else 202
        return result.to_dict()

    @app.post("/api/login/sessions")
    async def api_create_login_session(
        payload: LoginSessionCreateRequest,
        request: Request,
    ) -> dict[str, Any]:
        """Mint a live one-time 10-min login link (private IP + ``mcp.key`` only)."""
        client_host = request.client.host if request.client else None
        if not is_allowed_client_ip(client_host):
            raise HTTPException(
                status_code=403,
                detail="Login session creation is restricted to private LAN / loopback / VPN addresses",
            )
        token = extract_api_key(request)
        if not token or not secret_store.verify_mcp_key(token):
            raise HTTPException(
                status_code=401,
                detail="Valid mcp.key required via Authorization: Bearer or X-API-Key",
                headers={"WWW-Authenticate": 'Bearer realm="let-dot-watch"'},
            )
        link = auth_manager.create_session(payload.platform, base_url=payload.base_url)
        return {
            "session_id": link.session_id,
            "platform": link.platform,
            "url": link.url,
            "expires_at": link.expires_at,
            "idle_timeout_sec": link.idle_timeout_sec,
        }

    # Zero-Token temporary web QR / OAuth login routes (/login/*).
    app.include_router(create_auth_router(auth_manager))

    # Streamable-HTTP MCP server at /mcp/ (+ /mcp 307 redirect), strictly guarded by mcp.key.
    resolved_frame_provider = frame_provider or PipelineFrameProvider(db, clock=time_fn)
    tool_ctx = ToolContext(db=db, frame_provider=resolved_frame_provider)
    mount_mcp(
        app,
        tool_ctx=tool_ctx,
        resolve_key=_build_mcp_key_resolver(secret_store, extra_mcp_keys, clock=time_fn),
        events_service=events_service,
    )

    return app


__all__ = [
    "IngestRequest",
    "LoginSessionCreateRequest",
    "create_app",
]
