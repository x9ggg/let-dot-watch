"""On-demand ephemeral headed Playwright Chromium manager for XHS & Douyin QR login.

Design guarantees (SPEC §3.2):
- **Lazy optional import**: ``playwright`` is imported ONLY inside ``start()`` so the base
  ``let-dot-watch`` installation works cleanly without ``playwright`` installed.
- **On-demand Xvfb + 0 MB idle RAM**: On headless Linux containers (no ``DISPLAY``),
  spawns an ephemeral ``Xvfb`` virtual display so Chromium runs genuinely headed
  (never ``HeadlessChrome``), and ALWAYS terminates & reaps both Chromium and ``Xvfb``
  immediately on login success, cancel, error, or 120s idle timeout.
- **Persistent device profile**: Uses ``launch_persistent_context`` at
  ``/data/profiles/{xhs,douyin}/`` and NEVER deletes the profile directory on close,
  preserving IndexedDB / LocalStorage / device fingerprint + returning an encrypted-ready
  cookie snapshot.
- **Interactive web streaming**: Exposes JPEG frame capture + mouse click/drag/wheel and
  keyboard forwarding so users can scan official QR codes and drag captcha sliders right
  from the temporary web UI.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

BrowserPlatform = Literal["xhs", "douyin"]
BrowserMode = Literal["auto", "headed", "headless"]

_VALID_BROWSER_MODES: Final[frozenset[str]] = frozenset({"auto", "headed", "headless"})
_ACTIVE_PROFILES: set[Path] = set()
_ACTIVE_PROFILES_LOCK = threading.Lock()

PLATFORM_LOGIN_URLS: Final[dict[BrowserPlatform, str]] = {
    "xhs": "https://www.xiaohongshu.com/explore",
    "douyin": "https://www.douyin.com/",
}

DEFAULT_VIEWPORT: Final[dict[str, int]] = {"width": 1120, "height": 760}
DEFAULT_LOCALE: Final[str] = "zh-CN"
DEFAULT_TIMEZONE: Final[str] = "Asia/Shanghai"

_DESKTOP_UA_DARWIN: Final[str] = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
_DESKTOP_UA_WIN32: Final[str] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
_DESKTOP_UA_LINUX: Final[str] = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def desktop_user_agent(platform_name: str | None = None) -> str:
    """Return a clean desktop Chrome User-Agent matching the target OS platform."""
    plat = (platform_name if platform_name is not None else sys.platform).strip().lower()
    if plat == "darwin":
        return _DESKTOP_UA_DARWIN
    if plat in {"win32", "cygwin", "msys"} or plat.startswith("win"):
        return _DESKTOP_UA_WIN32
    return _DESKTOP_UA_LINUX


DESKTOP_USER_AGENT: Final[str] = desktop_user_agent()

#: Standard desktop browser init script preventing Playwright automation leaks.
INIT_SCRIPT_CLEAN_DESKTOP: Final[str] = """
Object.defineProperty(navigator, 'webdriver', {
  get: () => undefined,
  configurable: true,
});
Object.defineProperty(navigator, 'languages', {
  get: () => ['zh-CN', 'zh', 'en'],
  configurable: true,
});
if (!window.chrome) {
  window.chrome = { runtime: {} };
} else if (!window.chrome.runtime) {
  window.chrome.runtime = {};
}
""".strip()

XVFB_MIN_DISPLAY: Final[int] = 99
XVFB_MAX_DISPLAY: Final[int] = 199
XVFB_READY_TIMEOUT_SEC: Final[float] = 3.0

#: XHS issues an unauthenticated guest ``web_session`` starting with ``0300``;
#: genuine authenticated ``web_session`` cookies start with ``0400``.
XHS_GUEST_SESSION_PREFIX: Final[str] = "0300"
XHS_AUTH_SESSION_PREFIX: Final[str] = "0400"

_XHS_USER_ME_CHECK_JS: Final[str] = """
async () => {
  try {
    const resp = await fetch("https://edith.xiaohongshu.com/api/sns/web/v2/user/me", {
      credentials: "include",
    });
    if (!resp.ok) {
      return { ok: false, status: resp.status };
    }
    const payload = await resp.json();
    return { ok: true, payload };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}
""".strip()

_XHS_LOGIN_MODAL_VISIBLE_JS: Final[str] = """
() => {
  const el = document.querySelector(".login-modal, .login-container .qrcode-img, [class*='login-modal']");
  if (!el) return false;
  const style = window.getComputedStyle(el);
  return style.display !== "none" && style.visibility !== "hidden";
}
""".strip()


class PlaywrightNotInstalledError(RuntimeError):
    """Raised when launching XHS/Douyin interactive browser login without playwright."""


class BrowserLoginError(RuntimeError):
    """Raised when the ephemeral Chromium session fails to start or interact."""


@dataclass(frozen=True, slots=True)
class BrowserInputEvent:
    """User input forwarded from the temporary login web UI to Playwright."""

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


def profile_dir_for(profiles_root: Path, platform: BrowserPlatform) -> Path:
    """Return the persistent device profile directory ``<profiles_root>/<platform>``."""
    return profiles_root / platform


def find_free_xvfb_display(
    *,
    min_display: int = XVFB_MIN_DISPLAY,
    max_display: int = XVFB_MAX_DISPLAY,
    x11_socket_dir: Path = Path("/tmp/.X11-unix"),
    lock_dir: Path = Path("/tmp"),
) -> int:
    """Return the first unused X11 display number in ``[min_display, max_display]``."""
    for display_num in range(min_display, max_display + 1):
        sock_path = x11_socket_dir / f"X{display_num}"
        lock_path = lock_dir / f".X{display_num}-lock"
        if not sock_path.exists() and not lock_path.exists():
            return display_num
    raise BrowserLoginError(
        f"No free Xvfb display available in range :{min_display}..:{max_display}"
    )


def cookies_indicate_logged_in(
    platform: BrowserPlatform,
    cookies: list[dict[str, Any]],
) -> bool:
    """Pure heuristic checking whether captured cookies indicate an authenticated session."""
    by_name = {
        str(c.get("name", "")): str(c.get("value", ""))
        for c in cookies
        if isinstance(c, dict) and c.get("name")
    }
    if platform == "xhs":
        # XHS issues an unauthenticated guest `web_session` starting with `0300...` —
        # strictly reject `0300` guest tokens; genuine logged-in sessions start with `0400...`.
        web_session = by_name.get("web_session", "").strip()
        customer_sso = by_name.get("customer-sso-sid", "").strip()
        valid_web_session = len(web_session) >= 16 and not web_session.startswith(
            XHS_GUEST_SESSION_PREFIX
        )
        valid_sso = len(customer_sso) >= 16 and not customer_sso.startswith(
            XHS_GUEST_SESSION_PREFIX
        )
        return valid_web_session or valid_sso
    if platform == "douyin":
        # Douyin sets sessionid / sessionid_ss / passport_auth_status / odin_tt on auth
        for key in ("sessionid", "sessionid_ss", "sid_guard", "sid_tt"):
            if len(by_name.get(key, "")) >= 8:
                return True
        return by_name.get("passport_auth_status", "").strip() in {"1", "true", "True"}
    return False


class EphemeralBrowserSession:
    """Manages one ephemeral Playwright persistent-context Chromium session (+ on-demand Xvfb)."""

    def __init__(
        self,
        *,
        platform: BrowserPlatform,
        profile_dir: Path,
        headless: bool | None = None,
        browser_mode: str | None = None,
        viewport: dict[str, int] | None = None,
        x11_socket_dir: Path = Path("/tmp/.X11-unix"),
        x11_lock_dir: Path = Path("/tmp"),
        xvfb_ready_timeout_sec: float = XVFB_READY_TIMEOUT_SEC,
    ) -> None:
        self.platform: BrowserPlatform = platform
        self.profile_dir: Path = profile_dir
        self._headless = headless
        if browser_mode is not None:
            normalized = browser_mode.strip().lower() or "auto"
            if normalized not in _VALID_BROWSER_MODES:
                raise ValueError(
                    f"Unsupported browser_mode {browser_mode!r}; expected 'auto', 'headed', or 'headless'"
                )
            self._browser_mode: str | None = normalized
        else:
            self._browser_mode = None
        self._viewport = dict(viewport or DEFAULT_VIEWPORT)
        self._x11_socket_dir = x11_socket_dir
        self._x11_lock_dir = x11_lock_dir
        self._xvfb_ready_timeout_sec = xvfb_ready_timeout_sec
        self._playwright: Any = None
        self._context: Any = None
        self._page: Any = None
        self._xvfb_proc: asyncio.subprocess.Process | None = None
        self._xvfb_display: str | None = None
        self._acquired_profile: Path | None = None
        self._lock = asyncio.Lock()
        self._closed = False
        self._started = False

    @property
    def is_running(self) -> bool:
        return self._started and not self._closed and self._context is not None

    @property
    def xvfb_display(self) -> str | None:
        return self._xvfb_display

    @property
    def has_xvfb_process(self) -> bool:
        return self._xvfb_proc is not None and self._xvfb_proc.returncode is None

    def _is_linux(self) -> bool:
        return sys.platform.startswith("linux")

    def _find_xvfb_binary(self) -> str | None:
        return shutil.which("Xvfb")

    def _effective_browser_mode(self) -> str:
        raw = (
            self._browser_mode
            if self._browser_mode is not None
            else os.environ.get("LET_DOT_WATCH_BROWSER_MODE", "auto")
        )
        mode = raw.strip().lower() or "auto"
        if mode not in _VALID_BROWSER_MODES:
            raise ValueError(
                f"Unsupported browser_mode {raw!r}; expected 'auto', 'headed', or 'headless'"
            )
        return mode

    def _resolve_headless(self) -> bool:
        if self._headless is not None:
            return self._headless
        mode = self._effective_browser_mode()
        if mode == "headed":
            return False
        if mode == "headless":
            return True
        if self._is_linux():
            if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
                return False
            # Headed via on-demand Xvfb when available; headless only if Xvfb is absent
            return self._find_xvfb_binary() is None
        # macOS (darwin) and Windows (win32) desktops launch headed in auto mode.
        return False

    def build_launch_options(
        self,
        *,
        headless: bool,
        display: str | None = None,
    ) -> dict[str, Any]:
        """Build clean desktop Chromium launch kwargs for ``launch_persistent_context``."""
        args = [
            "--disable-blink-features=AutomationControlled",
            "--no-first-run",
            "--no-default-browser-check",
            "--lang=zh-CN",
            "--window-size=1280,800",
        ]
        if self._is_linux():
            args.insert(1, "--disable-dev-shm-usage")
        options: dict[str, Any] = {
            "user_data_dir": str(self.profile_dir),
            "headless": headless,
            "viewport": dict(self._viewport),
            "user_agent": desktop_user_agent(),
            "locale": DEFAULT_LOCALE,
            "timezone_id": DEFAULT_TIMEZONE,
            "color_scheme": "light",
            "ignore_default_args": ["--enable-automation"],
            "args": args,
        }
        if display is not None:
            options["env"] = {**os.environ, "DISPLAY": display}
        return options

    async def _start_xvfb(self, xvfb_bin: str) -> str:
        """Spawn an ephemeral ``Xvfb`` server on a free display and wait until ready."""
        display_num = find_free_xvfb_display(
            x11_socket_dir=self._x11_socket_dir,
            lock_dir=self._x11_lock_dir,
        )
        display = f":{display_num}"
        proc = await asyncio.create_subprocess_exec(
            xvfb_bin,
            display,
            "-screen",
            "0",
            "1280x860x24",
            "-nolisten",
            "tcp",
            "-ac",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        self._xvfb_proc = proc
        self._xvfb_display = display

        sock_path = self._x11_socket_dir / f"X{display_num}"
        deadline = time.monotonic() + max(0.05, self._xvfb_ready_timeout_sec)
        while time.monotonic() < deadline:
            if proc.returncode is not None:
                await self._stop_xvfb()
                raise BrowserLoginError(
                    f"Xvfb exited unexpectedly (code={proc.returncode}) on display {display}"
                )
            if sock_path.exists():
                return display
            await asyncio.sleep(0.05)

        if proc.returncode is not None:
            await self._stop_xvfb()
            raise BrowserLoginError(
                f"Xvfb exited unexpectedly (code={proc.returncode}) on display {display}"
            )
        return display

    async def _stop_xvfb(self) -> None:
        """Terminate and reap any spawned ephemeral ``Xvfb`` subprocess (0 idle processes)."""
        proc = self._xvfb_proc
        self._xvfb_proc = None
        self._xvfb_display = None
        if proc is None:
            return
        with contextlib.suppress(Exception):
            if proc.returncode is None:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except TimeoutError:
                    proc.kill()
                    await proc.wait()

    async def start(self) -> None:
        """Launch headed Chromium (+ on-demand Xvfb on headless Linux) with persistent profile."""
        async with self._lock:
            if self._started and not self._closed:
                return
            try:
                from playwright.async_api import async_playwright
            except ImportError as exc:
                raise PlaywrightNotInstalledError(
                    "未安装 Playwright（`let-dot-watch[login]`）。"
                    "请运行 `uv pip install 'let-dot-watch[login]' && playwright install chromium` 后重试。"
                ) from exc

            self.profile_dir.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(self.profile_dir, 0o700)

            resolved_profile = self.profile_dir.resolve()
            with _ACTIVE_PROFILES_LOCK:
                if resolved_profile in _ACTIVE_PROFILES:
                    raise BrowserLoginError(
                        "Another login browser session is already using this profile directory"
                    )
                _ACTIVE_PROFILES.add(resolved_profile)
                self._acquired_profile = resolved_profile

            try:
                display: str | None = os.environ.get("DISPLAY") or None
                wayland_display: str | None = os.environ.get("WAYLAND_DISPLAY") or None
                headless = self._resolve_headless()
                if not headless and display is None and wayland_display is None and self._is_linux():
                    xvfb_bin = self._find_xvfb_binary()
                    if xvfb_bin is not None:
                        display = await self._start_xvfb(xvfb_bin)

                self._playwright = await async_playwright().start()
                launch_options = self.build_launch_options(headless=headless, display=display)
                self._context = await self._playwright.chromium.launch_persistent_context(
                    **launch_options
                )
                await self._context.add_init_script(INIT_SCRIPT_CLEAN_DESKTOP)
                self._page = (
                    self._context.pages[0]
                    if self._context.pages
                    else await self._context.new_page()
                )
                await self._page.goto(
                    PLATFORM_LOGIN_URLS[self.platform],
                    wait_until="domcontentloaded",
                    timeout=30_000,
                )
                self._started = True
                self._closed = False
            except BaseException as exc:
                await self._close_unlocked()
                if isinstance(exc, BrowserLoginError):
                    raise
                if isinstance(exc, Exception):
                    raise BrowserLoginError(
                        f"Failed to launch Chromium for {self.platform}: {exc}"
                    ) from exc
                raise

    async def screenshot_jpeg(self, *, quality: int = 70) -> bytes:
        """Capture live JPEG screenshot of the interactive login page."""
        async with self._lock:
            if not self.is_running or self._page is None:
                raise BrowserLoginError("Browser login session is not active")
            data: bytes = await self._page.screenshot(type="jpeg", quality=max(20, min(quality, 95)))
            return data

    async def send_input(self, event: BrowserInputEvent) -> None:
        """Forward mouse click, slider drag, wheel scroll, or keyboard input to the browser."""
        async with self._lock:
            if not self.is_running or self._page is None:
                raise BrowserLoginError("Browser login session is not active")
            mouse = self._page.mouse
            keyboard = self._page.keyboard

            if event.kind == "click":
                await mouse.click(event.x, event.y)
            elif event.kind == "down":
                await mouse.move(event.x, event.y)
                await mouse.down()
            elif event.kind == "move":
                await mouse.move(event.x, event.y)
            elif event.kind == "up":
                await mouse.move(event.x, event.y)
                await mouse.up()
            elif event.kind == "drag":
                target_x = event.end_x if event.end_x is not None else event.x
                target_y = event.end_y if event.end_y is not None else event.y
                await mouse.move(event.x, event.y)
                await mouse.down()
                await mouse.move(target_x, target_y, steps=max(2, min(event.steps, 40)))
                await mouse.up()
            elif event.kind == "wheel":
                await mouse.wheel(event.delta_x, event.delta_y)
            elif event.kind == "type" and event.text:
                await keyboard.type(event.text)
            elif event.kind == "press" and event.key:
                await keyboard.press(event.key)

    async def _verify_xhs_page_logged_in(self, web_session: str) -> bool:
        """Live in-page verification against ``/api/sns/web/v2/user/me`` to reject XHS guests."""
        if self._page is None:
            return web_session.startswith(XHS_AUTH_SESSION_PREFIX)
        try:
            result = await self._page.evaluate(_XHS_USER_ME_CHECK_JS)
        except Exception:
            result = None

        if isinstance(result, dict) and result.get("ok") is True:
            payload = result.get("payload")
            if isinstance(payload, dict):
                data = payload.get("data")
                if isinstance(data, dict):
                    if data.get("guest") is True:
                        return False
                    user_id = str(data.get("user_id") or "").strip()
                    if payload.get("success") is True and not user_id:
                        return False
                    if data.get("guest") is False and bool(user_id):
                        return True
            return False

        # Fallback only when API is unreachable: require `0400` auth cookie AND no visible login modal
        if not web_session.startswith(XHS_AUTH_SESSION_PREFIX):
            return False
        try:
            modal_visible = bool(await self._page.evaluate(_XHS_LOGIN_MODAL_VISIBLE_JS))
        except Exception:
            modal_visible = False
        return not modal_visible

    async def check_logged_in(self) -> bool:
        """Check whether the user has completed QR scan / slider login."""
        async with self._lock:
            if not self.is_running or self._context is None:
                return False
            cookies = await self._context.cookies()
            if not cookies_indicate_logged_in(self.platform, cookies):
                return False
            if self.platform == "xhs":
                web_session = ""
                for cookie in cookies:
                    if isinstance(cookie, dict) and cookie.get("name") == "web_session":
                        web_session = str(cookie.get("value") or "").strip()
                        break
                return await self._verify_xhs_page_logged_in(web_session)
            return True

    async def export_cookie_snapshot(self) -> dict[str, Any]:
        """Export encrypted-storage-ready cookie snapshot + persistent profile metadata."""
        async with self._lock:
            if not self.is_running or self._context is None or self._page is None:
                raise BrowserLoginError("Browser login session is not active")
            raw_cookies: list[dict[str, Any]] = await self._context.cookies()
            cookie_map = {
                str(c["name"]): str(c.get("value", ""))
                for c in raw_cookies
                if isinstance(c, dict) and c.get("name")
            }
            user_agent = ""
            try:
                user_agent = str(await self._page.evaluate("() => navigator.userAgent"))
            except Exception:
                user_agent = ""
            return {
                "platform": self.platform,
                "cookies": cookie_map,
                "raw_cookies": raw_cookies,
                "profile_dir": str(self.profile_dir),
                "user_agent": user_agent,
                "captured_at": int(time.time()),
            }

    async def _close_unlocked(self) -> None:
        self._closed = True
        self._started = False
        self._page = None
        if self._context is not None:
            with contextlib.suppress(Exception):
                await self._context.close()
            self._context = None
        if self._playwright is not None:
            with contextlib.suppress(Exception):
                await self._playwright.stop()
            self._playwright = None
        await self._stop_xvfb()
        if self._acquired_profile is not None:
            with _ACTIVE_PROFILES_LOCK:
                _ACTIVE_PROFILES.discard(self._acquired_profile)
            self._acquired_profile = None
        # IMPORTANT: self.profile_dir is NEVER deleted — device profile stays persisted!

    async def close(self) -> None:
        """Kill Chromium & Xvfb immediately (0 idle RAM) while preserving ``self.profile_dir``."""
        async with self._lock:
            await self._close_unlocked()


__all__ = [
    "DEFAULT_LOCALE",
    "DEFAULT_TIMEZONE",
    "DEFAULT_VIEWPORT",
    "DESKTOP_USER_AGENT",
    "INIT_SCRIPT_CLEAN_DESKTOP",
    "PLATFORM_LOGIN_URLS",
    "BrowserInputEvent",
    "BrowserLoginError",
    "BrowserMode",
    "BrowserPlatform",
    "EphemeralBrowserSession",
    "PlaywrightNotInstalledError",
    "cookies_indicate_logged_in",
    "desktop_user_agent",
    "find_free_xvfb_display",
    "profile_dir_for",
]
