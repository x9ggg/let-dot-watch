"""Zero-Token temporary web QR / OAuth login manager and FastAPI router (SPEC §3).

Security & lifecycle guarantees:
- One-time high-entropy 10-minute login links: ``/login/<session_id>?token=<tok>``.
- Private / loopback / VPN IP guard (RFC1918, 127/8, ::1, CGNAT/Tailscale 100.64/10,
  IPv6 ULA fc00::/7, link-local fe80::/10; rejects public internet IPs with 403).
- Auto-destroys session & kills ephemeral Playwright Chromium immediately on login
  success, manual cancel, 120s idle timeout, or 10-min TTL (0 idle browser RAM).
- Preserves persistent device profile directories ``/data/profiles/{xhs,douyin}/`` and
  persists encrypted credential snapshots via ``SecretStore`` (``auth_<platform>.enc``, 0600).
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import ipaddress
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

import httpx
import structlog
from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from let_dot_watch.auth.bilibili_qr import (
    BilibiliQRChallenge,
    generate_bilibili_qr,
    poll_bilibili_qr,
)
from let_dot_watch.auth.browser_qr import (
    BrowserInputEvent,
    BrowserPlatform,
    EphemeralBrowserSession,
    PlaywrightNotInstalledError,
)
from let_dot_watch.auth.youtube_oauth import (
    TESTING_TRAP_WARNING_ZH,
    OAuthStartResult,
    YouTubeOAuthError,
    build_authorization_request,
    exchange_authorization_code,
    verify_oauth_state,
)
from let_dot_watch.config import SecretStore, Settings, constant_time_equals
from let_dot_watch.db import Database
from let_dot_watch.sources.base import VALID_PLATFORMS, Platform

logger = structlog.get_logger(__name__)

SessionState = Literal["pending", "scanned", "success", "cancelled", "expired", "error"]

#: Allowed IP networks for the temporary login UI (private LAN / loopback / VPN / Tailscale).
ALLOWED_CLIENT_NETWORKS: Final[
    tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # Tailscale / CGNAT VPN
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),  # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
)

PLATFORM_LABELS: Final[dict[Platform, str]] = {
    "bilibili": "B 站（官方原生二维码 · 0 浏览器内存）",
    "youtube": "YouTube（Google OAuth 2.0 只读授权）",
    "xhs": "小红书（临时有头扫码 · 持久化设备档案）",
    "douyin": "抖音（临时有头扫码 · 持久化设备档案）",
}


def is_allowed_client_ip(host: str | None) -> bool:
    """Return ``True`` iff ``host`` is a private, loopback, link-local, or VPN IP address."""
    if not host:
        return False
    cleaned = host.strip()
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return any(addr in net for net in ALLOWED_CLIENT_NETWORKS)


@dataclass(frozen=True, slots=True)
class LoginLink:
    """One-time temporary login link returned to CLI / Web admin."""

    session_id: str
    platform: Platform
    token: str
    url: str
    expires_at: float
    idle_timeout_sec: int


@dataclass
class LoginSession:
    """In-memory ephemeral login session (auto-destroyed on completion/cancel/idle/expiry)."""

    session_id: str
    platform: Platform
    token: str
    created_at: float
    expires_at: float
    last_activity_at: float
    opened_at: float | None = None
    idle_timeout_sec: int = 120
    state: SessionState = "pending"
    message: str = "等待开始登录"
    bilibili_qr: BilibiliQRChallenge | None = None
    youtube_oauth: OAuthStartResult | None = None
    browser: EphemeralBrowserSession | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    def is_expired(self, now: float) -> bool:
        if now >= self.expires_at:
            return True
        if self.opened_at is not None or self.browser is not None or self.state != "pending":
            return (now - self.last_activity_at) >= self.idle_timeout_sec
        return False

    def touch(self, now: float) -> None:
        self.last_activity_at = now

    def mark_opened(self, now: float) -> None:
        if self.opened_at is None:
            self.opened_at = now
        self.last_activity_at = now


class InputPayload(BaseModel):
    """JSON body accepted by ``POST /login/{session_id}/input``."""

    kind: Literal["click", "down", "move", "up", "drag", "wheel", "type", "press"]
    x: float = 0.0
    y: float = 0.0
    end_x: float | None = None
    end_y: float | None = None
    delta_x: float = 0.0
    delta_y: float = 0.0
    text: str = ""
    key: str = ""
    steps: int = 12


class AuthManager:
    """Manages temporary login sessions, browser lifecycle, and encrypted credential storage."""

    def __init__(
        self,
        *,
        settings: Settings,
        secret_store: SecretStore,
        db: Database | None = None,
        clock: Callable[[], float] = time.time,
        http_client: httpx.AsyncClient | None = None,
        browser_factory: Callable[[BrowserPlatform, Path], EphemeralBrowserSession] | None = None,
        youtube_client_secret_provider: Callable[[], str] | None = None,
    ) -> None:
        self._settings = settings
        self._secret_store = secret_store
        self._db = db
        self._clock = clock
        self._http_client = http_client
        self._browser_factory = browser_factory
        self._youtube_client_secret_provider = youtube_client_secret_provider
        self._sessions: dict[str, LoginSession] = {}
        self._lock = asyncio.Lock()
        self._reaper_stop = asyncio.Event()
        self._reaper_task: asyncio.Task[None] | None = None

    @property
    def active_session_count(self) -> int:
        return len(self._sessions)

    @property
    def active_browser_count(self) -> int:
        return sum(1 for s in self._sessions.values() if s.browser is not None and s.browser.is_running)

    def create_session(
        self,
        platform: Platform,
        *,
        base_url: str | None = None,
        ttl_sec: int | None = None,
        idle_timeout_sec: int | None = None,
    ) -> LoginLink:
        """Create a one-time high-entropy 10-min temporary login link."""
        if platform not in VALID_PLATFORMS:
            raise ValueError(f"Unsupported platform {platform!r}; expected {VALID_PLATFORMS}")

        now = self._clock()
        ttl = int(ttl_sec if ttl_sec is not None else self._settings.login_session_ttl_sec)
        idle = int(
            idle_timeout_sec
            if idle_timeout_sec is not None
            else self._settings.login_idle_timeout_sec
        )
        session_id = secrets.token_urlsafe(16)
        token = secrets.token_urlsafe(32)
        session = LoginSession(
            session_id=session_id,
            platform=platform,
            token=token,
            created_at=now,
            expires_at=now + ttl,
            last_activity_at=now,
            idle_timeout_sec=idle,
        )
        self._sessions[session_id] = session

        resolved_base = (
            base_url
            or self._settings.public_base_url
            or f"http://{self._settings.host}:{self._settings.port}"
        ).rstrip("/")
        url = f"{resolved_base}/login/{session_id}?token={token}"
        return LoginLink(
            session_id=session_id,
            platform=platform,
            token=token,
            url=url,
            expires_at=session.expires_at,
            idle_timeout_sec=idle,
        )

    async def get_verified_session(
        self,
        session_id: str,
        token: str | None,
        *,
        touch: bool = True,
        mark_opened: bool = False,
    ) -> LoginSession:
        """Verify session existence, constant-time token, and TTL/idle timeout.

        Passive polling endpoints (``/frame``, ``/status``) MUST pass ``touch=False``
        so an unattended open tab cannot defeat the 120s idle timeout. Unopened links
        stay valid for their full TTL (default 10 min) with 0 browser RAM until opened.
        """
        now = self._clock()
        session = self._sessions.get(session_id)
        if session is None:
            raise HTTPException(status_code=404, detail="Login session not found or already closed")
        if not constant_time_equals(token, session.token):
            raise HTTPException(status_code=403, detail="Invalid login session token")
        if session.is_expired(now):
            await self.destroy_session(session_id, final_state="expired")
            raise HTTPException(status_code=410, detail="Login session expired (TTL or 120s idle)")
        if mark_opened:
            session.mark_opened(now)
        elif touch:
            session.touch(now)
        return session

    async def destroy_session(
        self,
        session_id: str,
        *,
        final_state: SessionState = "cancelled",
    ) -> bool:
        """Immediately destroy a session and kill any ephemeral Chromium process (0 idle RAM)."""
        async with self._lock:
            session = self._sessions.pop(session_id, None)
        if session is None:
            return False
        session.state = final_state
        if session.browser is not None:
            try:
                await session.browser.close()
            except Exception as exc:
                logger.warning(
                    "login_browser_close_error",
                    platform=session.platform,
                    error=str(exc),
                )
            session.browser = None
        return True

    async def reap_expired_sessions(self) -> int:
        """Destroy all sessions past TTL or 120s idle timeout."""
        now = self._clock()
        expired_ids = [
            sid for sid, sess in list(self._sessions.items()) if sess.is_expired(now)
        ]
        reaped = 0
        for sid in expired_ids:
            if await self.destroy_session(sid, final_state="expired"):
                reaped += 1
        return reaped

    async def close_all(self) -> None:
        """Stop background reaper and destroy every active login session & browser."""
        self._reaper_stop.set()
        if self._reaper_task is not None:
            self._reaper_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._reaper_task
            self._reaper_task = None
        for sid in list(self._sessions.keys()):
            await self.destroy_session(sid, final_state="cancelled")

    def start_reaper(self, *, interval_sec: float = 10.0) -> None:
        """Start background task reaping idle/expired login sessions."""
        if self._reaper_task is not None and not self._reaper_task.done():
            return
        self._reaper_stop.clear()
        self._reaper_task = asyncio.create_task(
            self._reaper_loop(interval_sec=interval_sec),
            name="let-dot-watch-auth-reaper",
        )

    async def _reaper_loop(self, *, interval_sec: float) -> None:
        while not self._reaper_stop.is_set():
            try:
                await self.reap_expired_sessions()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("auth_reaper_error", error=str(exc))
            try:
                await asyncio.wait_for(self._reaper_stop.wait(), timeout=interval_sec)
            except TimeoutError:
                continue

    async def _persist_platform_auth(
        self,
        platform: Platform,
        payload: dict[str, Any],
    ) -> None:
        """Encrypt and save platform credentials (0600) and re-enable expired sources."""
        self._secret_store.ensure_keys()
        self._secret_store.save_platform_auth(platform, payload)
        if self._db is not None:
            src = await self._db.get_source(platform)
            if src is not None and src.get("auth_state") in {"auth_expired", "backoff", "unconfigured"}:
                await self._db.update_source_scan_state(
                    int(src["id"]),
                    auth_state="ok",
                    consecutive_fails=0,
                    enabled=True,
                    next_run_at=self._clock(),
                    now=self._clock(),
                )

    async def ensure_bilibili_qr(self, session: LoginSession) -> BilibiliQRChallenge:
        if session.opened_at is None:
            session.opened_at = self._clock()
        if session.bilibili_qr is None:
            session.bilibili_qr = await generate_bilibili_qr(http_client=self._http_client)
            session.message = "请使用 B 站手机 App 扫描下方二维码"
        return session.bilibili_qr

    def ensure_youtube_oauth(
        self,
        session: LoginSession,
        *,
        callback_url: str,
    ) -> OAuthStartResult | None:
        if session.opened_at is None:
            session.opened_at = self._clock()
        if session.youtube_oauth is not None:
            return session.youtube_oauth
        client_id, _ = self._secret_store.youtube_client(self._settings.youtube_oauth_client_id)
        if not client_id:
            session.message = "私有播放列表请先在本机运行 let-dot-watch setup --youtube。"
            return None
        session.youtube_oauth = build_authorization_request(
            client_id=client_id,
            redirect_uri=callback_url,
        )
        session.message = "请点击下方按钮前往 Google 官方授权页面"
        session.meta["youtube_client_id"] = client_id
        return session.youtube_oauth

    def claim_youtube_session(self, state: str | None) -> LoginSession:
        """Consume one matching flow before the first await so callbacks cannot race."""
        for session in self._sessions.values():
            oauth = session.youtube_oauth
            if session.platform == "youtube" and oauth and verify_oauth_state(oauth.state, state):
                break
        else:
            raise HTTPException(status_code=400, detail="Invalid or already used OAuth state")
        del self._sessions[session.session_id]
        if session.is_expired(self._clock()):
            raise HTTPException(status_code=410, detail="OAuth session expired")
        return session

    async def ensure_browser_session(self, session: LoginSession) -> EphemeralBrowserSession:
        if session.platform not in ("xhs", "douyin"):
            raise HTTPException(status_code=400, detail="Browser login only applies to xhs/douyin")
        if session.opened_at is None:
            session.opened_at = self._clock()
        if session.browser is None:
            bplat: BrowserPlatform = "xhs" if session.platform == "xhs" else "douyin"
            profile_dir = self._settings.profile_dir_for(bplat)
            if self._browser_factory is not None:
                browser = self._browser_factory(bplat, profile_dir)
            else:
                browser = EphemeralBrowserSession(
                    platform=bplat,
                    profile_dir=profile_dir,
                    browser_mode=getattr(self._settings, "browser_mode", "auto"),
                )
            await browser.start()
            session.browser = browser
            session.message = "请在画面中扫码登录（如弹出滑块验证可直接按住拖动）"
        return session.browser

    async def poll_session_status(self, session: LoginSession) -> dict[str, Any]:
        """Poll current login progress; on success encrypt credentials and destroy session."""
        if session.platform == "bilibili":
            qr = await self.ensure_bilibili_qr(session)
            res = await poll_bilibili_qr(qr.qrcode_key, http_client=self._http_client)
            prev_state = session.state
            session.state = res.status
            session.message = res.message
            if prev_state != "scanned" and res.status == "scanned":
                session.touch(self._clock())
            if res.status == "success":
                payload = {
                    "platform": "bilibili",
                    "cookies": dict(res.cookies or {}),
                    "refresh_token": res.refresh_token,
                    "saved_at": int(self._clock()),
                }
                await self._persist_platform_auth("bilibili", payload)
                await self.destroy_session(session.session_id, final_state="success")
                return {
                    "state": "success",
                    "message": "B 站登录成功，凭据已加密保存（0600），临时链接已自动销毁。",
                }
            if res.status == "expired":
                # Regenerate QR on next load if expired
                session.bilibili_qr = None
            return {"state": res.status, "message": res.message}

        if session.platform in ("xhs", "douyin"):
            if session.state == "success":
                return {"state": "success", "message": session.message}
            if session.browser is None or not session.browser.is_running:
                return {"state": session.state, "message": session.message}
            logged_in = await session.browser.check_logged_in()
            if logged_in:
                session.state = "success"
                snapshot = await session.browser.export_cookie_snapshot()
                await self._persist_platform_auth(session.platform, snapshot)
                await self.destroy_session(session.session_id, final_state="success")
                return {
                    "state": "success",
                    "message": (
                        f"{session.platform} 登录成功！浏览器进程已立即关闭释放内存，"
                        "设备档案已永久保留，凭据快照已加密保存（0600）。"
                    ),
                }
            return {"state": "pending", "message": session.message}

        # YouTube OAuth completes via callback endpoint
        return {"state": session.state, "message": session.message}

    async def complete_youtube_oauth(
        self,
        session: LoginSession,
        *,
        code: str,
        state: str,
    ) -> dict[str, Any]:
        """Complete YouTube OAuth callback with constant-time CSRF check & encrypted storage."""
        if session.platform != "youtube" or session.youtube_oauth is None:
            raise HTTPException(status_code=400, detail="No active YouTube OAuth flow for session")
        if not verify_oauth_state(session.youtube_oauth.state, state):
            raise HTTPException(status_code=400, detail="OAuth CSRF state mismatch")

        client_id, client_secret = self._secret_store.youtube_client(
            self._settings.youtube_oauth_client_id
        )
        if not client_id or client_id != session.meta.get("youtube_client_id"):
            raise HTTPException(status_code=409, detail="OAuth client changed. Restart login.")
        if self._youtube_client_secret_provider is not None:
            client_secret = self._youtube_client_secret_provider()

        token_payload = await exchange_authorization_code(
            client_id=client_id,
            client_secret=client_secret,
            code=code,
            redirect_uri=session.youtube_oauth.redirect_uri,
            code_verifier=session.youtube_oauth.code_verifier,
            http_client=self._http_client,
        )
        if not token_payload.get("access_token") or not token_payload.get("refresh_token"):
            raise YouTubeOAuthError("Incomplete OAuth grant. Authorize offline access again.")
        await self._persist_platform_auth("youtube", token_payload)
        await self.destroy_session(session.session_id, final_state="success")
        return token_payload


# ---------------------------------------------------------------------------
# Self-contained HTML temporary login UI
# ---------------------------------------------------------------------------


def _render_login_html(
    *,
    session: LoginSession,
    token: str,
    body_html: str,
    extra_script: str,
    now: float | None = None,
) -> str:
    title = html.escape(PLATFORM_LABELS[session.platform])
    sid = html.escape(session.session_id)
    tok = html.escape(token)
    current = time.time() if now is None else now
    remaining = max(1, int(session.expires_at - current))
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>let-dot-watch 临时安全登录 · {title}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
  .card {{ max-width: 1180px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 24px; box-shadow: 0 12px 32px rgba(0,0,0,.35); }}
  h1 {{ margin: 0 0 8px; font-size: 20px; }}
  .meta {{ color: #94a3b8; font-size: 13px; margin-bottom: 16px; }}
  .status {{ padding: 12px 14px; border-radius: 10px; background: #0f172a; border: 1px solid #334155; margin: 14px 0; font-size: 14px; }}
  .status.ok {{ border-color: #22c55e; color: #86efac; }}
  .status.err {{ border-color: #ef4444; color: #fca5a5; }}
  .done-banner {{ display: none; padding: 18px 20px; border-radius: 12px; background: #052e16; border: 1px solid #22c55e; color: #86efac; font-size: 16px; font-weight: 600; margin: 16px 0; }}
  .warn {{ padding: 12px 14px; border-radius: 10px; background: #422006; border: 1px solid #ca8a04; color: #fde68a; font-size: 13px; margin: 14px 0; line-height: 1.6; }}
  .qr-box {{ display: inline-block; background: #fff; padding: 14px; border-radius: 12px; }}
  .btn {{ display: inline-block; padding: 10px 16px; border-radius: 8px; border: 0; font-size: 14px; cursor: pointer; text-decoration: none; font-weight: 600; }}
  .btn-primary {{ background: #2563eb; color: #fff; }}
  .btn-danger {{ background: #dc2626; color: #fff; margin-left: 8px; }}
  .viewport {{ width: 100%; max-width: 1120px; border: 1px solid #475569; border-radius: 10px; background: #020617; cursor: crosshair; user-select: none; -webkit-user-drag: none; }}
</style>
</head>
<body>
<div class="card">
  <h1>let-dot-watch 临时安全登录 · {title}</h1>
  <div class="meta">一次性安全链接（最长剩余 {remaining} 秒 · 无操作 {session.idle_timeout_sec} 秒自动销毁 · 仅限局域网/回环/VPN 访问）</div>
  <div id="status" class="status">{html.escape(session.message)}</div>
  <div id="doneBanner" class="done-banner">✓ 登录已完成，可关闭此标签页</div>
  {body_html}
  <div style="margin-top:16px;">
    <button class="btn btn-danger" id="cancelBtn" type="button">取消并立即关闭会话</button>
  </div>
</div>
<script>
const SID = {sid!r};
const TOKEN = {tok!r};
const statusEl = document.getElementById('status');
const doneBannerEl = document.getElementById('doneBanner');
const cancelBtnEl = document.getElementById('cancelBtn');
let stopped = false;

function setStatus(text, cls) {{
  statusEl.textContent = text;
  statusEl.className = 'status' + (cls ? ' ' + cls : '');
}}

function markCompleted() {{
  stopped = true;
  if (doneBannerEl) doneBannerEl.style.display = 'block';
  if (cancelBtnEl) cancelBtnEl.style.display = 'none';
  const screenEl = document.getElementById('screen');
  if (screenEl) screenEl.style.display = 'none';
  const screenWrap = document.getElementById('screenWrap');
  if (screenWrap) screenWrap.style.display = 'none';
  const qrBox = document.querySelector('.qr-box');
  if (qrBox) qrBox.style.display = 'none';
}}

cancelBtnEl.addEventListener('click', async () => {{
  stopped = true;
  await fetch(`/login/${{SID}}/cancel?token=${{encodeURIComponent(TOKEN)}}`, {{ method: 'POST' }});
  setStatus('已取消登录并销毁临时会话与浏览器进程。', 'err');
}});

{extra_script}
</script>
</body>
</html>"""


def _guard_private_ip(request: Request) -> None:
    client_host = request.client.host if request.client else None
    if not is_allowed_client_ip(client_host):
        raise HTTPException(
            status_code=403,
            detail="Temporary login UI is restricted to private LAN / loopback / VPN addresses",
        )


def create_auth_router(manager: AuthManager) -> APIRouter:
    """Create the FastAPI ``APIRouter`` mounted at ``/login`` for all 4 platforms."""
    router = APIRouter(prefix="/login", tags=["auth"])

    @router.get("/{session_id}", response_class=HTMLResponse)
    async def login_page(
        session_id: str,
        request: Request,
        token: str = Query(...),
    ) -> HTMLResponse:
        _guard_private_ip(request)
        session = await manager.get_verified_session(
            session_id,
            token,
            touch=True,
            mark_opened=True,
        )
        now = manager._clock()

        if session.platform == "bilibili":
            qr = await manager.ensure_bilibili_qr(session)
            body = f'<div class="qr-box">{qr.svg}</div>'
            script = """
async function poll() {
  if (stopped) return;
  try {
    const r = await fetch(`/login/${SID}/status?token=${encodeURIComponent(TOKEN)}`);
    const d = await r.json();
    if (!r.ok) { stopped = true; setStatus(d.detail || '会话已失效', 'err'); return; }
    setStatus(d.message || d.state, d.state === 'success' ? 'ok' : (d.state === 'error' || d.state === 'expired' ? 'err' : ''));
    if (d.state === 'success' || d.state === 'done') { markCompleted(); return; }
    if (d.state === 'cancelled') { stopped = true; return; }
  } catch (e) {}
  setTimeout(poll, 2000);
}
poll();
"""
            return HTMLResponse(
                _render_login_html(session=session, token=token, body_html=body, extra_script=script, now=now)
            )

        if session.platform == "youtube":
            callback_url = str(request.url_for("youtube_oauth_callback"))
            oauth = manager.ensure_youtube_oauth(session, callback_url=callback_url)
            warn_html = f'<div class="warn">{html.escape(TESTING_TRAP_WARNING_ZH)}</div>'
            if oauth is not None:
                body = (
                    warn_html
                    + f'<p><a class="btn btn-primary" href="{html.escape(oauth.authorize_url)}">'
                    "前往 Google 官方只读授权（youtube.readonly）</a></p>"
                )
            else:
                body = (
                    warn_html
                    + "<p>私有播放列表请在本机运行 let-dot-watch setup --youtube 后重新登录。公开或不公开列出的播放列表可以免登录使用。</p>"
                )
            return HTMLResponse(
                _render_login_html(session=session, token=token, body_html=body, extra_script="", now=now)
            )

        # XHS / Douyin interactive browser QR + slider UI
        try:
            await manager.ensure_browser_session(session)
        except PlaywrightNotInstalledError as exc:
            body = f'<div class="warn">{html.escape(str(exc))}</div>'
            return HTMLResponse(
                _render_login_html(session=session, token=token, body_html=body, extra_script="", now=now)
            )

        body = (
            '<div class="warn">提示：请直接用官方 App 扫码；若出现滑块验证码，直接在画面上按住鼠标拖动滑块即可。'
            "登录成功后将自动关闭浏览器进程释放内存，并永久保留设备档案。</div>"
            '<div id="screenWrap"><img id="screen" class="viewport" style="display:none;" alt="Live login viewport" draggable="false"/></div>'
        )
        script = """
const img = document.getElementById('screen');
let dragging = false;
function toCoords(ev) {
  const rect = img.getBoundingClientRect();
  const natW = img.naturalWidth || 1120;
  const natH = img.naturalHeight || 760;
  return {
    x: Math.round(((ev.clientX - rect.left) / rect.width) * natW),
    y: Math.round(((ev.clientY - rect.top) / rect.height) * natH)
  };
}
async function sendInput(payload) {
  if (stopped) return;
  await fetch(`/login/${SID}/input?token=${encodeURIComponent(TOKEN)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
}
img.addEventListener('mousedown', (ev) => { dragging = true; const p = toCoords(ev); sendInput({ kind: 'down', x: p.x, y: p.y }); });
img.addEventListener('mousemove', (ev) => { if (!dragging) return; const p = toCoords(ev); sendInput({ kind: 'move', x: p.x, y: p.y }); });
window.addEventListener('mouseup', (ev) => { if (!dragging) return; dragging = false; const p = toCoords(ev); sendInput({ kind: 'up', x: p.x, y: p.y }); });
img.addEventListener('wheel', (ev) => { ev.preventDefault(); sendInput({ kind: 'wheel', delta_x: ev.deltaX, delta_y: ev.deltaY }); }, { passive: false });
window.addEventListener('keydown', (ev) => {
  if (stopped) return;
  if (ev.key.length === 1) sendInput({ kind: 'type', text: ev.key });
  else sendInput({ kind: 'press', key: ev.key });
});
async function refreshFrame() {
  if (stopped) return;
  try {
    const r = await fetch(`/login/${SID}/frame?token=${encodeURIComponent(TOKEN)}&t=${Date.now()}`);
    if (r.ok && !stopped) {
      const blob = await r.blob();
      const url = URL.createObjectURL(blob);
      const old = img.src;
      img.src = url;
      img.style.display = 'block';
      if (old && old.startsWith('blob:')) URL.revokeObjectURL(old);
    }
  } catch (e) {}
  if (!stopped) setTimeout(refreshFrame, 700);
}
async function pollStatus() {
  if (stopped) return;
  try {
    const r = await fetch(`/login/${SID}/status?token=${encodeURIComponent(TOKEN)}`);
    const d = await r.json();
    if (!r.ok) { stopped = true; setStatus(d.detail || '会话已失效', 'err'); return; }
    setStatus(d.message || d.state, (d.state === 'success' || d.state === 'done') ? 'ok' : '');
    if (d.state === 'success' || d.state === 'done') { markCompleted(); return; }
  } catch (e) {}
  if (!stopped) setTimeout(pollStatus, 2000);
}
refreshFrame();
pollStatus();
"""
        return HTMLResponse(
            _render_login_html(session=session, token=token, body_html=body, extra_script=script, now=now)
        )

    @router.get("/{session_id}/status")
    async def login_status(
        session_id: str,
        request: Request,
        token: str = Query(...),
    ) -> JSONResponse:
        _guard_private_ip(request)
        session = await manager.get_verified_session(session_id, token, touch=False)
        data = await manager.poll_session_status(session)
        return JSONResponse(data)

    @router.post("/{session_id}/cancel")
    async def login_cancel(
        session_id: str,
        request: Request,
        token: str = Query(...),
    ) -> JSONResponse:
        _guard_private_ip(request)
        await manager.get_verified_session(session_id, token, touch=False)
        await manager.destroy_session(session_id, final_state="cancelled")
        return JSONResponse({"state": "cancelled", "message": "会话已取消并关闭"})

    @router.get("/{session_id}/frame")
    async def login_frame(
        session_id: str,
        request: Request,
        token: str = Query(...),
    ) -> Response:
        _guard_private_ip(request)
        session = await manager.get_verified_session(session_id, token, touch=False)
        browser = await manager.ensure_browser_session(session)
        jpeg = await browser.screenshot_jpeg(quality=70)
        return Response(content=jpeg, media_type="image/jpeg")

    @router.post("/{session_id}/input")
    async def login_input(
        session_id: str,
        payload: InputPayload,
        request: Request,
        token: str = Query(...),
    ) -> JSONResponse:
        _guard_private_ip(request)
        session = await manager.get_verified_session(session_id, token)
        browser = await manager.ensure_browser_session(session)
        await browser.send_input(
            BrowserInputEvent(
                kind=payload.kind,
                x=payload.x,
                y=payload.y,
                end_x=payload.end_x,
                end_y=payload.end_y,
                delta_x=payload.delta_x,
                delta_y=payload.delta_y,
                text=payload.text,
                key=payload.key,
                steps=payload.steps,
            )
        )
        return JSONResponse({"ok": True})

    @router.get("/oauth/callback", name="youtube_oauth_callback", response_class=HTMLResponse)
    async def youtube_oauth_callback(
        request: Request,
        code: str | None = Query(default=None),
        state: str | None = Query(default=None),
        error: str | None = Query(default=None),
    ) -> HTMLResponse:
        _guard_private_ip(request)
        if not state or not (code or error):
            raise HTTPException(status_code=400, detail="Missing OAuth code or state parameter")
        session = manager.claim_youtube_session(state)
        if error or not code:
            raise HTTPException(status_code=400, detail="Google OAuth 未授权，请重新登录。")
        try:
            await manager.complete_youtube_oauth(session, code=code, state=state)
        except (YouTubeOAuthError, httpx.HTTPError, ValueError) as exc:
            raise HTTPException(
                status_code=502, detail="Google 授权失败，请检查配置后重新登录。"
            ) from exc
        secrets_dir_escaped = html.escape(str(manager._settings.secrets_dir))
        return HTMLResponse(
            "<!doctype html><html lang='zh-CN'><meta charset='utf-8'>"
            "<body style='font-family:sans-serif;background:#0f172a;color:#86efac;padding:32px;'>"
            "<h2>YouTube OAuth 授权成功！</h2>"
            f"<p>Refresh Token 已使用 AES-256-GCM 加密保存至本地加密凭据目录（<code>{secrets_dir_escaped}</code>），临时会话已销毁。</p>"
            "</body></html>"
        )

    return router


__all__ = [
    "ALLOWED_CLIENT_NETWORKS",
    "PLATFORM_LABELS",
    "AuthManager",
    "InputPayload",
    "LoginLink",
    "LoginSession",
    "SessionState",
    "create_auth_router",
    "is_allowed_client_ip",
]
