"""MCP Events extension (`events/list`, `events/subscribe`, `events/unsubscribe`).

Implements SPEC §6.2 & Invariant I3:
- Exposes event ``item.ready`` over the same authenticated Streamable-HTTP endpoint.
- Dynamically advertises ``"capabilities": {"events": {}}`` on ``initialize`` and
  ``server/discover`` ONLY for API keys carrying ``events`` permission.
- Synchronous webhook ``verification`` challenge (``webhook-id: msg_verification_<hex>``,
  Standard Webhooks HMAC-SHA256, requires 2xx + exact JSON ``challenge`` echo) executed
  BEFORE acquiring any SQLite lock.
- TTL clamped strictly to ``<= 24h`` (86,400,000 ms) and checked against a SINGLE
  post-lock ``now`` timestamp (`expires_at > now`), eliminating the ``dtk`` I3 bug.
- Stores callback URL and signing secret encrypted with AES-256-GCM + row-level AAD.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import sqlite3
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Final, Literal, Protocol
from uuid import uuid4

import structlog
from mcp.server.extension import Extension, MethodBinding
from mcp.shared.exceptions import MCPError
from mcp.types import RequestParams
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from let_dot_watch.config import redact_secrets
from let_dot_watch.db import Database, SubscriptionError
from let_dot_watch.mcp.delivery import (
    EVENT_NAME,
    CallbackError,
    HttpWebhookSender,
    WebhookSender,
    signing_key,
    subscription_aad,
    validate_callback_url,
)

log = structlog.get_logger(__name__)

MAX_TTL_MS: Final[int] = 24 * 60 * 60 * 1000  # 24 hours
MAX_TTL_SECONDS: Final[float] = 86_400.0


class EncryptFn(Protocol):
    """Row-level AES-256-GCM encryption callable matching ``SecretStore.encrypt_field``."""

    def __call__(self, plaintext: str, *, aad: str) -> bytes: ...


class EventFilterArgs(BaseModel):
    """Subscription arguments for ``item.ready`` (empty object subscribes to all ready items)."""

    model_config = ConfigDict(extra="ignore")


class WebhookDeliveryTarget(BaseModel):
    """Webhook delivery configuration provided by the MCP Events subscriber."""

    model_config = ConfigDict(extra="ignore")

    mode: Literal["webhook"]
    url: str = Field(min_length=1, max_length=4096, repr=False)
    secret: str | None = Field(default=None, max_length=256, repr=False)


class EventSubscriptionRequest(BaseModel):
    """Wire payload for ``events/subscribe`` and ``events/unsubscribe`` (MCP 2026-07-28 compatible)."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    name: Literal["item.ready"]
    arguments: EventFilterArgs | None = None
    delivery: WebhookDeliveryTarget
    ttl_ms: int | None = Field(
        default=None,
        gt=0,
        le=2**53 - 1,
        alias="ttlMs",
    )
    cursor: str | None = None

    @field_validator("ttl_ms", mode="before")
    @classmethod
    def _validate_ttl_int(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("ttlMs must be a positive integer")
        return value


class ItemReadyEventData(BaseModel):
    """Schema advertised for ``item.ready`` event payloads."""

    item_id: str
    platform: Literal["youtube", "bilibili", "xhs", "douyin"]
    content_id: str
    part_id: str = "1"
    content_kind: Literal["video", "note", "article", "gallery"]
    source_type: Literal["collection", "share"]
    priority: int
    title: str
    author: str
    url: str
    duration_sec: float | None = None
    transcript_source: str
    transcript_complete: bool = True
    text_mode: Literal["full", "excerpt"]
    text: str | None = None
    excerpt_head: str | None = None
    excerpt_tail: str | None = None
    truncated: bool = False
    total_chars: int = 0
    platform_summary: str | None = None
    guidance: str


def has_events_permission(ctx: Any) -> bool:
    """Return True iff the authenticated transport principal is allowed MCP Events."""
    request = getattr(ctx, "request", None)
    state = getattr(request, "state", None)
    principal = getattr(state, "principal", None)
    if principal is None:
        return False
    check = getattr(principal, "has_events_permission", None)
    if callable(check):
        return bool(check())
    if isinstance(check, bool):
        return check
    permissions = getattr(principal, "permissions", ())
    return "events" in permissions


async def advertise_events_capability(ctx: Any, call_next: Any) -> Any:
    """Middleware that dynamically advertises ``capabilities.events`` only to permitted keys."""
    result = await call_next(ctx)
    if ctx.method not in ("initialize", "server/discover") or not has_events_permission(ctx):
        return result
    if isinstance(result, dict):
        body = dict(result)
    else:
        body = result.model_dump(by_alias=True, exclude_none=True)
    caps = dict(body.get("capabilities") or {})
    caps["events"] = {}
    return {**body, "capabilities": caps}


def target_digest(url: str) -> str:
    """Compute a deterministic SHA-256 hex digest for matching subscription targets without plaintext."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def clamp_ttl_seconds(ttl_ms: int) -> float:
    """Clamp requested TTL in milliseconds into ``(0, 86400]`` seconds."""
    if ttl_ms <= 0:
        raise ValueError("ttlMs must be positive")
    return min(ttl_ms / 1000.0, MAX_TTL_SECONDS)


async def verify_webhook_endpoint(
    sender: WebhookSender,
    url: str,
    secret: str,
    subscription_id: str,
    *,
    challenge: str | None = None,
) -> str:
    """Perform the synchronous Standard Webhooks verification handshake.

    Sends ``webhook-id: msg_verification_<hex>`` signed with ``secret`` and requires
    a 2xx JSON response echoing the exact ``challenge`` string.
    """
    validate_callback_url(url)
    signing_key(secret)
    token = challenge if challenge is not None else secrets.token_urlsafe(32)
    webhook_id = "msg_verification_" + secrets.token_hex(16)
    status, reply_bytes = await sender.send_signed(
        url,
        subscription_id,
        webhook_id,
        {"type": "verification", "challenge": token},
        secret,
        read_challenge=True,
    )
    if 200 <= status < 300:
        try:
            decoded = json.loads(reply_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            decoded = None
        if isinstance(decoded, dict) and decoded.get("challenge") == token:
            return token
    raise CallbackError("challenge_failed", retryable=False)


class EventsService:
    """Transport-agnostic MCP Events service enforcing I3 and I9 against SQLite."""

    def __init__(
        self,
        db: Database,
        *,
        encrypt_field: EncryptFn,
        sender: WebhookSender | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._db = db
        self._encrypt_field = encrypt_field
        self._sender: WebhookSender = sender or HttpWebhookSender()
        self._clock = clock or time.time
        # Serializes in-process lookup -> encrypt -> write so row-level AAD always matches sub_id;
        # network verification ALWAYS runs outside this lock.
        self._reg_lock = asyncio.Lock()

    def list_events(self) -> dict[str, Any]:
        return {
            "events": [
                {
                    "name": EVENT_NAME,
                    "delivery": ["webhook"],
                    "description": (
                        "Emitted only after an item has its 100% complete transcript or text stored "
                        "(never partial previews). Includes inline short text (<=16 KiB) or excerpts "
                        "plus concise discussion guidance and an untrusted-data security guard."
                    ),
                    "inputSchema": EventFilterArgs.model_json_schema(),
                    "payloadSchema": ItemReadyEventData.model_json_schema(),
                }
            ]
        }

    async def subscribe(
        self,
        *,
        key_id: str,
        url: str,
        secret: str,
        ttl_ms: int = MAX_TTL_MS,
        key_expires_at: float | datetime | None = None,
        event_name: str = EVENT_NAME,
    ) -> dict[str, Any]:
        """Verify callback synchronously outside DB lock, then commit with post-lock I3 check."""
        validate_callback_url(url)
        signing_key(secret)
        ttl_seconds = clamp_ttl_seconds(ttl_ms)
        digest = target_digest(url)

        existing_id = await self._find_active_subscription_id(key_id, event_name, digest)
        candidate_id = existing_id or str(uuid4())

        # Synchronous verification challenge BEFORE taking any lock (no network I/O in DB tx!).
        await verify_webhook_endpoint(self._sender, url, secret, candidate_id)

        key_exp_ts: float | None = None
        if isinstance(key_expires_at, datetime):
            key_exp_ts = key_expires_at.timestamp()
        elif isinstance(key_expires_at, (int, float)):
            key_exp_ts = float(key_expires_at)

        async with self._reg_lock:
            # Re-check active ID right before encrypting so AAD always binds to the exact row ID.
            # If the previously existing subscription expired or was cancelled during verification,
            # allocate a brand-new UUID rather than colliding on the retired PK!
            current_id = await self._find_active_subscription_id(key_id, event_name, digest)
            if current_id is not None:
                sub_id = current_id
            elif existing_id is not None:
                sub_id = str(uuid4())
            else:
                sub_id = candidate_id

            for attempt in range(2):
                url_enc = self._encrypt_field(url, aad=subscription_aad(sub_id, "callback_url"))
                secret_enc = self._encrypt_field(
                    secret, aad=subscription_aad(sub_id, "signing_secret")
                )
                # Pass now=None so Database.create_or_renew_subscription captures ONE post-lock now
                # via its clock inside BEGIN IMMEDIATE (Invariant I3).
                try:
                    sub = await self._db.create_or_renew_subscription(
                        subscription_id=sub_id,
                        key_id=key_id,
                        event_name=event_name,
                        target_digest=digest,
                        callback_url_enc=url_enc,
                        signing_secret_enc=secret_enc,
                        ttl_sec=ttl_seconds,
                        max_ttl_sec=MAX_TTL_SECONDS,
                        key_expires_at=key_exp_ts,
                        now=None,
                    )
                    break
                except sqlite3.IntegrityError:
                    if attempt == 1:
                        raise
                    # Narrow expiry race between _find_active_subscription_id and BEGIN IMMEDIATE:
                    # mint a fresh UUID + matching row-level AAD and retry once.
                    sub_id = str(uuid4())

        expires_dt = datetime.fromtimestamp(float(sub["expires_at"]), UTC)
        return {
            "id": str(sub["id"]),
            "refreshBefore": expires_dt.isoformat(),
            "cursor": None,
            "truncated": False,
        }

    async def unsubscribe(
        self,
        *,
        key_id: str,
        url: str,
        event_name: str = EVENT_NAME,
    ) -> dict[str, Any]:
        """Cancel active subscription(s) matching ``(key_id, event_name, url)`` and live outbox rows."""
        validate_callback_url(url)
        digest = target_digest(url)
        t_now = float(self._clock())
        subs = await self._db.list_subscriptions(key_id=key_id, active_only=True, now=t_now)
        for sub in subs:
            if sub["event_name"] == event_name and sub["target_digest"] == digest:
                await self._db.cancel_subscription(str(sub["id"]), key_id=key_id, now=t_now)
        return {}

    async def _find_active_subscription_id(
        self, key_id: str, event_name: str, digest: str
    ) -> str | None:
        t_now = float(self._clock())
        subs = await self._db.list_subscriptions(key_id=key_id, active_only=True, now=t_now)
        for sub in subs:
            if sub["event_name"] == event_name and sub["target_digest"] == digest:
                return str(sub["id"])
        return None


class LetDotWatchEventsExtension(Extension):
    """MCP 2.x Extension registering ``events/list``, ``events/subscribe``, ``events/unsubscribe``."""

    identifier = "dev.let-dot-watch/item-events"

    def __init__(self, service: EventsService) -> None:
        self._service = service

    def methods(self) -> list[MethodBinding]:
        return [
            MethodBinding(method, RequestParams, self.handle)
            for method in ("events/list", "events/subscribe", "events/unsubscribe")
        ]

    async def handle(self, ctx: Any, params: Any) -> dict[str, Any]:
        if not has_events_permission(ctx):
            log.warning("mcp.events.forbidden", method=ctx.method)
            raise MCPError(-32003, "events permission required")

        raw_params = ctx.params if isinstance(ctx.params, dict) else {}
        log.info(
            "mcp.events.request",
            method=ctx.method,
            param_keys=sorted(str(k) for k in raw_params),
        )

        if ctx.method == "events/list":
            return self._service.list_events()

        principal = ctx.request.state.principal
        key_id = str(principal.key_id)
        key_expires_at = getattr(principal, "expires_at", None)

        try:
            req = EventSubscriptionRequest.model_validate(raw_params)
            if ctx.method == "events/subscribe":
                if not req.delivery.secret:
                    log.warning("mcp.events.param_error", method=ctx.method, detail="missing signing secret")
                    raise MCPError(-32602, "missing signing secret")
                ttl_ms = req.ttl_ms if req.ttl_ms is not None else MAX_TTL_MS
                result = await self._service.subscribe(
                    key_id=key_id,
                    url=req.delivery.url,
                    secret=req.delivery.secret,
                    ttl_ms=ttl_ms,
                    key_expires_at=key_expires_at,
                    event_name=req.name,
                )
                log.info(
                    "mcp.events.subscribed",
                    sub_id=result["id"],
                    expires_at=result["refreshBefore"],
                )
                return result
            result = await self._service.unsubscribe(
                key_id=key_id,
                url=req.delivery.url,
                event_name=req.name,
            )
            log.info("mcp.events.unsubscribed", key_id_prefix=key_id[:12])
            return result
        except MCPError:
            raise
        except CallbackError as exc:
            # Never leak callback URL or signing secret back to client or logs.
            log.warning("mcp.events.callback_failed", method=ctx.method, reason=exc.reason)
            raise MCPError(
                -32015,
                "Callback verification failed",
                {"reason": exc.reason},
            ) from None
        except ValidationError as exc:
            safe_errors = [
                {
                    "loc": [str(part) for part in err.get("loc", ())],
                    "type": str(err.get("type", "")),
                }
                for err in exc.errors()
            ]
            log.warning("mcp.events.validation_failed", method=ctx.method, errors=safe_errors)
            raise MCPError(-32602, "Invalid event subscription parameters") from None
        except (ValueError, SubscriptionError) as exc:
            log.warning(
                "mcp.events.param_error",
                method=ctx.method,
                error_type=type(exc).__name__,
                detail=str(redact_secrets(str(exc))),
            )
            raise MCPError(-32602, "Invalid event subscription parameters") from None


__all__ = [
    "EVENT_NAME",
    "MAX_TTL_MS",
    "MAX_TTL_SECONDS",
    "EncryptFn",
    "EventFilterArgs",
    "EventSubscriptionRequest",
    "EventsService",
    "ItemReadyEventData",
    "LetDotWatchEventsExtension",
    "WebhookDeliveryTarget",
    "advertise_events_capability",
    "clamp_ttl_seconds",
    "has_events_permission",
    "target_digest",
    "verify_webhook_endpoint",
]
