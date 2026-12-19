"""YouTube Google OAuth 2.0 web authorization + Testing 7-day expiry guard (SPEC §3.2).

Key features:
- Scope strictly minimized to ``https://www.googleapis.com/auth/youtube.readonly``.
- Uses ``access_type=offline&prompt=consent`` + PKCE (S256) + constant-time CSRF ``state``.
- Explicitly checks & warns about the Google Cloud OAuth "Testing" mode 7-day
  refresh token expiration trap, and reminds users that public playlists and
  direct share links work with zero login.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import urlencode

import httpx

GOOGLE_AUTH_URL: Final[str] = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL: Final[str] = "https://oauth2.googleapis.com/token"
YOUTUBE_READONLY_SCOPE: Final[str] = "https://www.googleapis.com/auth/youtube.readonly"

#: Google Cloud OAuth apps in "Testing" publishing status expire refresh tokens after 7 days.
GOOGLE_TESTING_EXPIRY_DAYS: Final[int] = 7
GOOGLE_TESTING_EXPIRY_SECONDS: Final[int] = GOOGLE_TESTING_EXPIRY_DAYS * 86400

TESTING_TRAP_WARNING_ZH: Final[str] = (
    "注意：Google Cloud OAuth 应用若停留在「Testing（测试）」状态，"
    "refresh_token 会在 7 天后自动失效（报 invalid_grant）。"
    "解决方法：① 在 Google Cloud Console -> OAuth consent screen 点击「Publish App」切换为「In production」；"
    "或 ② 将你的专用播放列表设为「不公开列出（Unlisted）/ 公开（Public）」，即可完全免登录运行。"
)


class YouTubeOAuthError(Exception):
    """Raised when YouTube OAuth state verification or token exchange fails."""


@dataclass(frozen=True, slots=True)
class OAuthStartResult:
    """Generated OAuth authorization request including PKCE verifier and CSRF state."""

    authorize_url: str
    state: str
    code_verifier: str
    redirect_uri: str
    warning: str = TESTING_TRAP_WARNING_ZH


@dataclass(frozen=True, slots=True)
class YouTubeOAuthHealth:
    """Health evaluation of stored YouTube OAuth credentials."""

    configured: bool
    has_refresh_token: bool
    oauth_app_status: str
    is_testing_mode: bool
    days_since_obtained: float | None
    days_remaining_if_testing: float | None
    expired_or_likely_expired: bool
    warning: str | None


def _pkce_challenge_s256(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def build_authorization_request(
    *,
    client_id: str,
    redirect_uri: str,
    state: str | None = None,
    code_verifier: str | None = None,
) -> OAuthStartResult:
    """Build a Google OAuth 2.0 PKCE authorization URL with offline refresh token consent."""
    cid = client_id.strip()
    if not cid:
        raise YouTubeOAuthError(
            "Missing YouTube OAuth client_id. Configure Google OAuth credentials "
            "or use a public/unlisted custom playlist without login."
        )
    resolved_state = state or secrets.token_urlsafe(32)
    resolved_verifier = code_verifier or secrets.token_urlsafe(48)
    challenge = _pkce_challenge_s256(resolved_verifier)

    params = {
        "client_id": cid,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": YOUTUBE_READONLY_SCOPE,
        "access_type": "offline",
        "prompt": "consent",
        "include_granted_scopes": "true",
        "state": resolved_state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return OAuthStartResult(
        authorize_url=f"{GOOGLE_AUTH_URL}?{urlencode(params)}",
        state=resolved_state,
        code_verifier=resolved_verifier,
        redirect_uri=redirect_uri,
        warning=TESTING_TRAP_WARNING_ZH,
    )


def verify_oauth_state(expected_state: str, received_state: str | None) -> bool:
    """Constant-time CSRF ``state`` parameter verification."""
    if not expected_state or not received_state:
        return False
    return hmac.compare_digest(expected_state.encode("utf-8"), received_state.encode("utf-8"))


async def exchange_authorization_code(
    *,
    client_id: str,
    client_secret: str,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    oauth_app_status: str = "unknown",
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Exchange OAuth authorization ``code`` for encrypted-storage token payload."""
    form = {
        "client_id": client_id,
        "client_secret": client_secret,
        "code": code,
        "redirect_uri": redirect_uri,
        "grant_type": "authorization_code",
        "code_verifier": code_verifier,
    }
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0)
    try:
        resp = await client.post(GOOGLE_TOKEN_URL, data=form)
    finally:
        if own_client:
            await client.aclose()

    try:
        data = resp.json()
    except ValueError as exc:
        raise YouTubeOAuthError(
            f"Google token endpoint returned non-JSON (HTTP {resp.status_code})"
        ) from exc

    if resp.status_code >= 400 or "error" in data:
        err = data.get("error", f"http_{resp.status_code}")
        desc = data.get("error_description", "")
        raise YouTubeOAuthError(f"YouTube OAuth exchange failed ({err}): {desc}")

    now = int(time.time())
    expires_in = int(data.get("expires_in", 3600))
    return {
        "access_token": str(data.get("access_token", "")),
        "refresh_token": str(data.get("refresh_token", "")),
        "token_type": str(data.get("token_type", "Bearer")),
        "scope": str(data.get("scope", YOUTUBE_READONLY_SCOPE)),
        "obtained_at": now,
        "expires_at": now + max(60, expires_in),
        "oauth_app_status": oauth_app_status,
        "client_id": client_id,
    }


async def refresh_access_token(
    *,
    client_id: str,
    client_secret: str,
    refresh_token: str,
    existing_auth: Mapping[str, Any] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Refresh an expired YouTube OAuth access token using the stored refresh token."""
    if not refresh_token:
        raise YouTubeOAuthError("No refresh_token available; re-run `let-dot-watch login youtube`.")

    form = {
        "client_id": client_id,
        "client_secret": client_secret,
        "refresh_token": refresh_token,
        "grant_type": "refresh_token",
    }
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0)
    try:
        resp = await client.post(GOOGLE_TOKEN_URL, data=form)
    finally:
        if own_client:
            await client.aclose()

    try:
        data = resp.json()
    except ValueError as exc:
        raise YouTubeOAuthError(
            f"Google token refresh returned non-JSON (HTTP {resp.status_code})"
        ) from exc

    if resp.status_code >= 400 or "error" in data:
        err = str(data.get("error", f"http_{resp.status_code}"))
        desc = str(data.get("error_description", ""))
        if err == "invalid_grant":
            raise YouTubeOAuthError(
                f"YouTube OAuth refresh_token 已失效 (invalid_grant: {desc})。"
                f"{TESTING_TRAP_WARNING_ZH}"
            )
        raise YouTubeOAuthError(f"YouTube OAuth refresh failed ({err}): {desc}")

    now = int(time.time())
    expires_in = int(data.get("expires_in", 3600))
    merged = dict(existing_auth or {})
    merged.update(
        {
            "access_token": str(data.get("access_token", "")),
            "refresh_token": str(data.get("refresh_token") or refresh_token),
            "token_type": str(data.get("token_type", "Bearer")),
            "scope": str(data.get("scope", merged.get("scope", YOUTUBE_READONLY_SCOPE))),
            "expires_at": now + max(60, expires_in),
            "refreshed_at": now,
        }
    )
    return merged


def check_youtube_oauth_health(
    auth_data: Mapping[str, Any] | None,
    *,
    now: float | None = None,
) -> YouTubeOAuthHealth:
    """Inspect YouTube OAuth state and explicitly flag the Testing 7-day expiry trap."""
    if not auth_data:
        return YouTubeOAuthHealth(
            configured=False,
            has_refresh_token=False,
            oauth_app_status="none",
            is_testing_mode=False,
            days_since_obtained=None,
            days_remaining_if_testing=None,
            expired_or_likely_expired=False,
            warning=(
                "未配置 YouTube OAuth：公开/不公开列出的自定义播放列表与分享直达均可免登录运行；"
                "如需读取私有播放列表，请先配置 Google OAuth 并将应用发布为 In production（避免 Testing 7 天过期坑）。"
            ),
        )

    current = time.time() if now is None else now
    refresh_token = str(auth_data.get("refresh_token") or "").strip()
    status = str(auth_data.get("oauth_app_status") or "unknown").strip().lower()
    is_testing = status != "production"

    obtained_raw = auth_data.get("obtained_at")
    days_since: float | None = None
    days_remaining: float | None = None
    if isinstance(obtained_raw, (int, float)) and obtained_raw > 0:
        days_since = max(0.0, (current - float(obtained_raw)) / 86400.0)
        days_remaining = max(0.0, GOOGLE_TESTING_EXPIRY_DAYS - days_since)

    if not refresh_token:
        return YouTubeOAuthHealth(
            configured=True,
            has_refresh_token=False,
            oauth_app_status=status,
            is_testing_mode=is_testing,
            days_since_obtained=days_since,
            days_remaining_if_testing=days_remaining,
            expired_or_likely_expired=True,
            warning=(
                "YouTube OAuth 缺少 refresh_token（需使用 access_type=offline&prompt=consent 重新授权）。"
                f" {TESTING_TRAP_WARNING_ZH}"
            ),
        )

    if is_testing:
        likely_expired = days_since is not None and days_since >= GOOGLE_TESTING_EXPIRY_DAYS
        if likely_expired:
            warn = (
                f"YouTube OAuth 处于「{status}」状态且已超过 {GOOGLE_TESTING_EXPIRY_DAYS} 天，"
                f"refresh_token 很可能已过期！{TESTING_TRAP_WARNING_ZH}"
            )
        elif days_remaining is not None and days_remaining <= 2.0:
            warn = (
                f"YouTube OAuth 处于「{status}」状态，距 7 天 Testing 过期仅剩约 "
                f"{days_remaining:.1f} 天！{TESTING_TRAP_WARNING_ZH}"
            )
        else:
            warn = (
                f"YouTube OAuth 当前未确认为 production（状态={status}）。"
                f"{TESTING_TRAP_WARNING_ZH}"
            )
        return YouTubeOAuthHealth(
            configured=True,
            has_refresh_token=True,
            oauth_app_status=status,
            is_testing_mode=True,
            days_since_obtained=days_since,
            days_remaining_if_testing=days_remaining,
            expired_or_likely_expired=likely_expired,
            warning=warn,
        )

    return YouTubeOAuthHealth(
        configured=True,
        has_refresh_token=True,
        oauth_app_status="production",
        is_testing_mode=False,
        days_since_obtained=days_since,
        days_remaining_if_testing=None,
        expired_or_likely_expired=False,
        warning=None,
    )


__all__ = [
    "GOOGLE_AUTH_URL",
    "GOOGLE_TESTING_EXPIRY_DAYS",
    "GOOGLE_TOKEN_URL",
    "TESTING_TRAP_WARNING_ZH",
    "YOUTUBE_READONLY_SCOPE",
    "OAuthStartResult",
    "YouTubeOAuthError",
    "YouTubeOAuthHealth",
    "build_authorization_request",
    "check_youtube_oauth_health",
    "exchange_authorization_code",
    "refresh_access_token",
    "verify_oauth_state",
]
