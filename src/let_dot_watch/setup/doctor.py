"""Layered end-to-end diagnostics (`let-dot-watch doctor`) for let-dot-watch.

Checks (in order, never leaking secret values):
1. SQLite runtime version (>= 3.35), WAL journal mode, and 8 core tables + FTS5.
2. `/data/secrets/` directory `0700` & file `0600` permissions + `mcp.key != ingest.key`.
3. FFmpeg binary availability.
4. `sherpa-onnx` / SenseVoiceSmall INT8 offline ASR readiness.
5. 4-platform auth & dedicated collection status (including YouTube OAuth Testing
   7-day expiry warning and explicit rejection of Watch Later `WL`).
6. MCP `/mcp/` reachability & auth isolation + pinned OpenAI `tunnel-client` health.
7. MCP Events subscriptions (I3 validity, AES-256-GCM decrypt, public HTTPS webhook,
   Standard Webhooks signing key) and Outbox queue health.
8. Runtime hardware & cache guardrails (Beelink ME mini N200 4C/12GB & N100 4C).
"""

from __future__ import annotations

import importlib.util
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal

import aiosqlite
import httpx

from let_dot_watch.auth.youtube_oauth import TESTING_TRAP_WARNING_ZH, check_youtube_oauth_health
from let_dot_watch.config import (
    SUPPORTED_PLATFORMS,
    SecretError,
    SecretKeyMissing,
    SecretStore,
    Settings,
    constant_time_equals,
)
from let_dot_watch.db import MIN_SQLITE_VERSION
from let_dot_watch.mcp.delivery import signing_key, subscription_aad, validate_callback_url
from let_dot_watch.mcp.tools import TOOL_NAMES
from let_dot_watch.media.asr import SenseVoiceASRBackend
from let_dot_watch.media.audio import probe_ffmpeg_capabilities
from let_dot_watch.platforms.paths import compute_instance_id, sqlite_readonly_uri
from let_dot_watch.setup.systemd import in_container
from let_dot_watch.setup.tunnel import (
    COMPOSE_HEALTH_URL,
    NATIVE_HEALTH_URL,
    TUNNEL_ENV_FILENAME,
    TUNNEL_IMAGE,
    TUNNEL_VERSION,
    TunnelInstallError,
    detect_host_os,
    dot_prompt_is_complete,
    probe_tunnel_health,
    read_env_file,
    render_dot_prompt,
)
from let_dot_watch.sources.base import InvalidSourceURLError, UnsupportedCollectionError
from let_dot_watch.sources.youtube import validate_youtube_playlist_id

CheckStatus = Literal["pass", "warn", "fail"]

REQUIRED_TABLES: Final[tuple[str, ...]] = (
    "sources",
    "seen_items",
    "items",
    "segments",
    "segments_fts",
    "assets",
    "jobs",
    "mcp_subscriptions",
    "mcp_outbox",
)

HARDWARE_NOTE: Final[str] = (
    "目标硬件：零刻 Beelink ME mini（Intel N200 4 核 4 线程 + 12GB 内存，兼容 N100 4 核 NAS）；"
    "同样支持 macOS / Windows / Linux 桌面原生运行；"
    "默认调度：快车道=4、慢车道 ASR=1（3 线程）、85°C 温控冷却 30s、2GB 媒体缓存 LRU。"
)

#: Checks whose non-failure is required for ``local_ready``.
LOCAL_CORE_CHECKS: Final[tuple[str, ...]] = ("sqlite", "secrets", "ffmpeg")


def host_os_name() -> str:
    """Return ``darwin`` / ``windows`` / ``linux`` (falls back to ``sys.platform``)."""
    try:
        return detect_host_os()
    except TunnelInstallError:
        return sys.platform


def _tunnel_start_hint() -> str:
    if in_container():
        return "启动 `docker compose -f docker/compose.yml --profile dot up -d`。"
    host = host_os_name()
    if host == "darwin":
        return "运行 `let-dot-watch up --dot`（由 LaunchAgent 后台托管 tunnel-client）。"
    if host == "windows":
        return "运行 `let-dot-watch up --dot`（由任务计划程序 `\\let-dot-watch\\` 后台托管 tunnel-client）。"
    return (
        "运行 `let-dot-watch up --dot`（`systemctl --user start let-dot-watch-tunnel.service`），"
        "NAS 上则执行 `docker compose -f docker/compose.yml --profile dot up -d`。"
    )


def _server_start_hint() -> str:
    if in_container():
        return "运行 `docker compose -f docker/compose.yml up -d`，再执行 `let-dot-watch doctor`。"
    return (
        "运行 `let-dot-watch up`（后台用户级服务）或 `let-dot-watch serve`（前台），"
        "再执行 `let-dot-watch doctor`。"
    )


def _ffmpeg_install_hint() -> str:
    host = host_os_name()
    if host == "darwin":
        return "macOS 执行 `brew install ffmpeg`。"
    if host == "windows":
        return "Windows 执行 `winget install -e --id Gyan.FFmpeg`，然后重新打开终端。"
    return "Linux 执行 `sudo apt-get install -y ffmpeg`（Docker 镜像已内置）。"


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Single layered diagnostic check result."""

    id: str
    layer: str
    status: CheckStatus
    summary: str
    fix: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "layer": self.layer,
            "status": self.status,
            "summary": self.summary,
        }
        if self.fix:
            payload["fix"] = self.fix
        if self.details:
            payload["details"] = self.details
        return payload


@dataclass(frozen=True, slots=True)
class DoctorReport:
    """Complete structured report returned by :func:`run_doctor`."""

    checks: tuple[CheckResult, ...]
    hardware_note: str = HARDWARE_NOTE
    platform: str = ""
    data_dir: str = ""
    strict_live: bool = False

    @property
    def ok(self) -> bool:
        if any(c.status == "fail" for c in self.checks):
            return False
        if not self.strict_live:
            return True
        tunnel = self.get("tunnel")
        if tunnel and tunnel.details.get("dot_enabled"):
            return self.fully_connected
        return self.local_ready

    def get(self, check_id: str) -> CheckResult | None:
        return next((c for c in self.checks if c.id == check_id), None)

    @property
    def local_ready(self) -> bool:
        """Local core (SQLite, secrets, FFmpeg; plus live MCP when strict) is usable."""
        for check_id in LOCAL_CORE_CHECKS:
            check = self.get(check_id)
            if check is None or check.status == "fail":
                return False
        if self.strict_live:
            mcp = self.get("mcp")
            if mcp is None or mcp.status != "pass":
                return False
        return True

    @property
    def fully_connected(self) -> bool:
        """Local ready AND Dot tunnel ready AND at least one active MCP Events subscription."""
        mcp = self.get("mcp")
        if not self.local_ready or mcp is None or mcp.status != "pass":
            return False
        tunnel = self.get("tunnel")
        events = self.get("events")
        if tunnel is None or tunnel.status != "pass" or not tunnel.details.get("dot_enabled"):
            return False
        if events is None:
            return False
        active_subs = int(events.details.get("active_subscriptions", 0) or 0)
        return events.status == "pass" and active_subs > 0

    @property
    def counts(self) -> dict[str, int]:
        return {
            "pass": sum(1 for c in self.checks if c.status == "pass"),
            "warn": sum(1 for c in self.checks if c.status == "warn"),
            "fail": sum(1 for c in self.checks if c.status == "fail"),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "counts": self.counts,
            "hardware_note": self.hardware_note,
            "platform": self.platform or host_os_name(),
            "data_dir": self.data_dir,
            "local_ready": self.local_ready,
            "fully_connected": self.fully_connected,
            "checks": [c.to_dict() for c in self.checks],
        }


def _parse_sqlite_version(version_str: str) -> tuple[int, int, int]:
    parts = [int(p) for p in version_str.split(".")[:3] if p.isdigit()]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


async def _check_sqlite(settings: Settings) -> tuple[CheckResult, bool]:
    db_path = settings.db_path
    if not db_path.is_file():
        return (
            CheckResult(
                id="sqlite",
                layer="storage",
                status="fail",
                summary=f"数据库文件不存在：{db_path}",
                fix="运行 `let-dot-watch setup`（或 `let-dot-watch setup --dot`）初始化 `/data` 与 SQLite WAL 数据库。",
            ),
            False,
        )

    try:
        async with aiosqlite.connect(sqlite_readonly_uri(db_path), uri=True) as conn:
            conn.row_factory = aiosqlite.Row
            cur = await conn.execute("SELECT sqlite_version();")
            ver_row = await cur.fetchone()
            await cur.close()
            version = str(ver_row[0]) if ver_row else "0.0.0"

            cur = await conn.execute("PRAGMA journal_mode;")
            mode_row = await cur.fetchone()
            await cur.close()
            journal_mode = str(mode_row[0]).lower() if mode_row else ""

            cur = await conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'view');"
            )
            existing = {str(r[0]) for r in await cur.fetchall()}
            await cur.close()
    except Exception as exc:
        return (
            CheckResult(
                id="sqlite",
                layer="storage",
                status="fail",
                summary=f"无法读取 SQLite 数据库：{type(exc).__name__}: {exc}",
                fix="检查文件权限与磁盘空间，或备份后运行 `let-dot-watch setup` 重新建表。",
            ),
            False,
        )

    missing_tables = [t for t in REQUIRED_TABLES if t not in existing]
    ver_ok = _parse_sqlite_version(version) >= MIN_SQLITE_VERSION
    wal_ok = journal_mode == "wal"

    problems: list[str] = []
    if not ver_ok:
        problems.append(f"SQLite 版本过低 ({version} < 3.35.0)")
    if not wal_ok:
        problems.append(f"journal_mode={journal_mode!r}（必须为 wal）")
    if missing_tables:
        problems.append(f"缺少表: {', '.join(missing_tables)}")

    details = {
        "db_path": str(db_path),
        "sqlite_version": version,
        "journal_mode": journal_mode,
        "missing_tables": missing_tables,
    }
    if problems:
        return (
            CheckResult(
                id="sqlite",
                layer="storage",
                status="fail",
                summary="；".join(problems),
                fix="运行 `let-dot-watch setup` 应用 schema.sql 并启用 WAL 模式。",
                details=details,
            ),
            not missing_tables,
        )

    return (
        CheckResult(
            id="sqlite",
            layer="storage",
            status="pass",
            summary=f"SQLite {version}，WAL 已启用，8 张核心表与 FTS5 完整",
            details=details,
        ),
        True,
    )


def _check_secrets(settings: Settings) -> CheckResult:
    store = SecretStore(settings.secrets_dir)
    if not store.secrets_dir.is_dir():
        return CheckResult(
            id="secrets",
            layer="security",
            status="fail",
            summary=f"密钥目录不存在：{store.secrets_dir}",
            fix="运行 `let-dot-watch setup` 生成 0600 隔离密钥（master.key / mcp.key / ingest.key）。",
        )

    perm_checks = store.check_permissions()
    bad_perms = [
        f"{p.path.name} ({oct(p.mode)})" for p in perm_checks if not p.ok
    ]
    permission_issues = [
        {
            "name": p.path.name,
            "mode": oct(p.mode),
            "mechanism": p.mechanism,
            "reason": p.reason,
        }
        for p in perm_checks
        if not p.ok
    ]
    mechanisms = sorted({p.mechanism for p in perm_checks})

    missing: list[str] = []
    mcp_key: str | None = None
    ingest_key: str | None = None
    try:
        store.get_master_key()
    except (SecretKeyMissing, SecretError):
        missing.append("master.key")
    try:
        mcp_key = store.get_mcp_key()
    except (SecretKeyMissing, SecretError):
        missing.append("mcp.key")
    try:
        ingest_key = store.get_ingest_key()
    except (SecretKeyMissing, SecretError):
        missing.append("ingest.key")

    isolated = True
    if mcp_key is not None and ingest_key is not None:
        isolated = not constant_time_equals(mcp_key, ingest_key)

    details = {
        "secrets_dir": str(store.secrets_dir),
        "checked_entries": len(perm_checks),
        "bad_permissions": bad_perms,
        "permission_issues": permission_issues,
        "mechanism": mechanisms[0] if len(mechanisms) == 1 else mechanisms,
        "missing_keys": missing,
        "keys_isolated": isolated,
        "has_openai_key": store.has_openai_key(),
    }

    if missing:
        return CheckResult(
            id="secrets",
            layer="security",
            status="fail",
            summary=f"缺少必要密钥文件：{', '.join(missing)}",
            fix="运行 `let-dot-watch setup` 自动补齐 0600 密钥。",
            details=details,
        )
    if not isolated:
        return CheckResult(
            id="secrets",
            layer="security",
            status="fail",
            summary="mcp.key 与 ingest.key 相同，违反权限隔离红线！",
            fix="删除 ingest.key 后重新运行 `let-dot-watch setup`，并更新插件/快捷指令中的 ingest.key。",
            details=details,
        )
    if bad_perms:
        if os.name == "nt":
            reasons = sorted({p.reason for p in perm_checks if not p.ok and p.reason})
            summary = (
                "密钥 NTFS DACL 过宽（必须仅当前用户 + SYSTEM 可访问）："
                f"{', '.join(p.path.name for p in perm_checks if not p.ok)}"
                + (f"（{'; '.join(reasons)}）" if reasons else "")
            )
            fix = (
                "重新运行 `let-dot-watch setup` 或 `let-dot-watch bootstrap`，自动恢复受保护的私有 "
                f"NTFS DACL（{store.secrets_dir}）；切勿手动授予 Everyone/Users 访问权限。"
            )
        else:
            summary = f"密钥权限过宽（必须目录 0700、文件 0600）：{', '.join(bad_perms)}"
            fix = f"执行 `chmod 0700 {store.secrets_dir} && chmod 0600 {store.secrets_dir}/*`。"
        return CheckResult(
            id="secrets",
            layer="security",
            status="fail",
            summary=summary,
            fix=fix,
            details=details,
        )

    summary_ok = (
        "secrets 目录与密钥文件均为私有 NTFS DACL（当前用户 + SYSTEM），mcp.key 与 ingest.key 严格隔离"
        if os.name == "nt"
        else "secrets 目录 0700、密钥文件 0600，mcp.key 与 ingest.key 严格隔离"
    )
    return CheckResult(
        id="secrets",
        layer="security",
        status="pass",
        summary=summary_ok,
        details=details,
    )


def _check_ffmpeg() -> CheckResult:
    caps = probe_ffmpeg_capabilities()
    ffmpeg_path = caps.get("path")
    details: dict[str, Any] = {
        "path": ffmpeg_path,
        "version": caps.get("version"),
        "supports_fd_protocol": bool(caps.get("supports_fd_protocol")),
    }
    if not caps.get("available"):
        if caps.get("error"):
            details["error"] = str(caps["error"])[:300]
        summary = (
            "未找到 ffmpeg 可执行文件（音频解码与关键帧抽取不可用）"
            if not ffmpeg_path
            else f"ffmpeg 无法正常运行：{ffmpeg_path}"
        )
        return CheckResult(
            id="ffmpeg",
            layer="media",
            status="fail",
            summary=summary,
            fix=_ffmpeg_install_hint(),
            details=details,
        )
    version_str = f" {details['version']}" if details["version"] else ""
    if not details["supports_fd_protocol"]:
        return CheckResult(
            id="ffmpeg",
            layer="media",
            status="warn",
            summary=(
                f"FFmpeg{version_str} 可用（{ffmpeg_path}），但不支持 `fd:` 输入协议；"
                "将回退为 stdin 管道流式解码（功能正常，性能略低）"
            ),
            fix="升级到较新版本的 FFmpeg。" + _ffmpeg_install_hint(),
            details=details,
        )
    return CheckResult(
        id="ffmpeg",
        layer="media",
        status="pass",
        summary=f"FFmpeg{version_str} 可用：{ffmpeg_path}",
        details=details,
    )


async def _check_browser() -> CheckResult:
    """Check the executable used by this interpreter, without opening a login session."""
    if importlib.util.find_spec("playwright") is not None:
        try:
            from playwright.async_api import async_playwright

            async with async_playwright() as playwright:
                executable = Path(playwright.chromium.executable_path)
                if executable.is_file() and os.access(executable, os.X_OK):
                    return CheckResult(
                        id="browser",
                        layer="media",
                        status="pass",
                        summary="Playwright Chromium 可执行文件已就绪（未发起登录）",
                    )
        except Exception:
            # Do not copy third-party diagnostics or environment values into the report.
            pass
    return CheckResult(
        id="browser",
        layer="media",
        status="warn",
        summary="未检测到可用的 Playwright Chromium，小红书和抖音扫码可能不可用",
        fix="检查 login 扩展与浏览器下载，再按安装手册修复浏览器。",
    )


def _check_asr(settings: Settings) -> CheckResult:
    model_dir = settings.effective_asr_model_dir
    backend = SenseVoiceASRBackend(
        model_dir=model_dir,
        num_threads=settings.asr_num_threads,
    )
    ok, reason = backend.check_availability()
    if ok:
        return CheckResult(
            id="asr",
            layer="media",
            status="pass",
            summary=(
                f"SenseVoiceSmall INT8 离线转写就绪（{settings.asr_num_threads} 线程，"
                "适配零刻 ME mini N200 / N100 4 核）"
            ),
            details={
                "model_dir": str(model_dir),
                "num_threads": settings.asr_num_threads,
                "detail": reason,
            },
        )

    return CheckResult(
        id="asr",
        layer="media",
        status="warn",
        summary=f"本地离线 ASR 未就绪（{reason}）；快车道字幕/图文仍可正常运行",
        fix=(
            "如需无字幕视频免费转写：运行 `let-dot-watch download-model` 自动下载 SenseVoiceSmall INT8 权重到 "
            f"`{model_dir}`（如尚未安装推理引擎请先安装 `let-dot-watch[asr]`）。"
        ),
        details={
            "model_dir": str(model_dir),
            "num_threads": settings.asr_num_threads,
        },
    )


async def _load_sources(settings: Settings) -> dict[str, dict[str, Any]]:
    if not settings.db_path.is_file():
        return {}
    try:
        async with aiosqlite.connect(sqlite_readonly_uri(settings.db_path), uri=True) as conn:
            conn.row_factory = aiosqlite.Row
            cur = await conn.execute("SELECT * FROM sources;")
            rows = await cur.fetchall()
            await cur.close()
            return {str(r["platform"]): dict(r) for r in rows}
    except Exception:
        return {}


def _check_single_platform(
    platform: str,
    settings: Settings,
    store: SecretStore,
    source: dict[str, Any] | None,
) -> CheckResult:
    check_id = f"platform.{platform}"
    try:
        auth_data = store.load_platform_auth(platform)
    except (SecretError, SecretKeyMissing, ValueError) as exc:
        return CheckResult(
            id=check_id,
            layer="platforms",
            status="fail",
            summary=f"{platform} 加密凭据解密失败：{type(exc).__name__}",
            fix=f"确认 master.key 未被替换，或运行 `let-dot-watch login {platform}` 重新登录。",
        )

    collection_id = str(source["collection_id"]) if source else None
    auth_state = str(source["auth_state"]) if source else "unconfigured"
    enabled = bool(source["enabled"]) if source else False
    baseline_done = bool(source and source.get("baseline_at") is not None)

    details: dict[str, Any] = {
        "platform": platform,
        "has_auth": auth_data is not None,
        "collection_id": collection_id,
        "enabled": enabled,
        "auth_state": auth_state,
        "baseline_done": baseline_done,
    }

    if platform == "youtube":
        if collection_id is not None:
            if collection_id.strip().lower() in {"wl", "ll"}:
                return CheckResult(
                    id=check_id,
                    layer="platforms",
                    status="fail",
                    summary=f"YouTube 专用播放列表配置非法（禁止 {collection_id.strip().upper()}）：官方系统列表不可用于轮询",
                    fix="在 YouTube 新建专用自定义播放列表（如「待讨论」），运行 `let-dot-watch bind youtube <播放列表链接或ID>` 替换。",
                    details=details,
                )
            try:
                validate_youtube_playlist_id(collection_id)
            except UnsupportedCollectionError as exc:
                return CheckResult(
                    id=check_id,
                    layer="platforms",
                    status="fail",
                    summary=f"YouTube 专用播放列表配置非法（禁止 WL）：{exc}",
                    fix="在 YouTube 新建专用自定义播放列表（如「待讨论」），运行 `let-dot-watch bind youtube <播放列表链接或ID>` 替换。",
                    details=details,
                )
            except InvalidSourceURLError as exc:
                return CheckResult(
                    id=check_id,
                    layer="platforms",
                    status="fail",
                    summary=f"YouTube 播放列表 ID 格式无效：{exc}",
                    fix="运行 `let-dot-watch bind youtube <播放列表链接或ID>` 重新绑定有效自定义播放列表。",
                    details=details,
                )

        yt_health = check_youtube_oauth_health(auth_data)
        details["oauth_status"] = yt_health.oauth_app_status
        details["is_testing_mode"] = yt_health.is_testing_mode
        if yt_health.days_remaining_if_testing is not None:
            details["days_remaining_if_testing"] = round(yt_health.days_remaining_if_testing, 1)

        if source and enabled and auth_state == "auth_expired":
            return CheckResult(
                id=check_id,
                layer="platforms",
                status="fail",
                summary=f"YouTube 登录已失效。{TESTING_TRAP_WARNING_ZH}",
                fix="运行 `let-dot-watch login youtube` 重新授权，并在 Google Cloud 将应用发布为 In production。",
                details=details,
            )
        if yt_health.configured and (yt_health.expired_or_likely_expired or yt_health.is_testing_mode):
            return CheckResult(
                id=check_id,
                layer="platforms",
                status="warn",
                summary=yt_health.warning or TESTING_TRAP_WARNING_ZH,
                fix="将 Google Cloud OAuth 发布为 In production（避免 7 天 Testing 过期），或将专用播放列表设为不公开列出/公开。",
                details=details,
            )
        if source is None:
            return CheckResult(
                id=check_id,
                layer="platforms",
                status="warn",
                summary="YouTube 尚未绑定专用播放列表（直接分享链接已可用，无需登录；绑定时禁止使用 WL）",
                fix="在 YouTube 创建专用播放列表（如「待讨论」）并绑定；私有列表需 `let-dot-watch login youtube`。",
                details=details,
            )
        mode_hint = "OAuth 已就绪" if yt_health.configured else "免登录模式（适用于公开/不公开播放列表）"
        return CheckResult(
            id=check_id,
            layer="platforms",
            status="pass",
            summary=f"YouTube 专用播放列表 `{collection_id}` 正常（{mode_hint}）",
            details=details,
        )

    if platform == "bilibili":
        if source and enabled and auth_state == "auth_expired":
            return CheckResult(
                id=check_id,
                layer="platforms",
                status="fail",
                summary="B 站登录已过期（auth_expired）",
                fix="运行 `let-dot-watch login bilibili` 扫码续期（0 浏览器内存）。",
                details=details,
            )
        if auth_data is None and source is None:
            return CheckResult(
                id=check_id,
                layer="platforms",
                status="warn",
                summary="B 站尚未扫码登录且未绑定专用收藏夹（直接分享链接仍可用）",
                fix="运行 `let-dot-watch login bilibili` 扫码登录，并绑定 1 个专用收藏夹。",
                details=details,
            )
        if auth_data is None:
            return CheckResult(
                id=check_id,
                layer="platforms",
                status="warn",
                summary=f"B 站已绑定收藏夹 `{collection_id}`，但未登录（私密收藏夹与 AI 字幕需要登录）",
                fix="运行 `let-dot-watch login bilibili` 扫码登录。",
                details=details,
            )
        if source is None:
            return CheckResult(
                id=check_id,
                layer="platforms",
                status="warn",
                summary="B 站已扫码登录，但尚未绑定专用收藏夹",
                fix="绑定 1 个 B 站专用收藏夹以启用后台增量巡检。",
                details=details,
            )
        return CheckResult(
            id=check_id,
            layer="platforms",
            status="pass",
            summary=f"B 站专用收藏夹 `{collection_id}` 与扫码凭据正常",
            details=details,
        )

    # xhs & douyin: persistent browser profile under /data/profiles/<platform>/
    profile_dir = settings.profiles_dir / platform
    profile_present = profile_dir.is_dir() and any(profile_dir.iterdir())
    details["profile_dir"] = str(profile_dir)
    details["profile_present"] = profile_present
    label = "小红书" if platform == "xhs" else "抖音"

    if source and enabled and auth_state == "auth_expired":
        return CheckResult(
            id=check_id,
            layer="platforms",
            status="fail",
            summary=f"{label}登录已失效（auth_expired）；分享直达通道不受影响",
            fix=f"运行 `let-dot-watch login {platform}` 打开临时网页扫码/拖滑块，保留持久化设备档案。",
            details=details,
        )
    if source and enabled and auth_state == "backoff":
        return CheckResult(
            id=check_id,
            layer="platforms",
            status="warn",
            summary=f"{label}收藏夹巡检处于风控指数退避中（45m→2h→6h）；分享直达不受影响",
            fix=f"等待自动退避恢复；若持续失败再运行 `let-dot-watch login {platform}` 重扫。",
            details=details,
        )
    if auth_data is not None and not profile_present:
        return CheckResult(
            id=check_id,
            layer="platforms",
            status="warn",
            summary=f"{label}仅有加密凭据快照但缺少持久化设备档案 `{profile_dir}`",
            fix=f"运行 `let-dot-watch login {platform}` 生成并保留完整设备 Profile（扫完自动关闭浏览器，空闲 0 进程）。",
            details=details,
        )
    if auth_data is None and source is None:
        return CheckResult(
            id=check_id,
            layer="platforms",
            status="warn",
            summary=f"{label}尚未扫码登录且未绑定专用收藏夹（分享直达可按需使用）",
            fix=f"运行 `let-dot-watch login {platform}` 扫码登录并绑定 1 个专用收藏夹。",
            details=details,
        )
    if auth_data is None:
        return CheckResult(
            id=check_id,
            layer="platforms",
            status="warn",
            summary=f"{label}已绑定收藏夹 `{collection_id}`，但尚未登录",
            fix=f"运行 `let-dot-watch login {platform}` 扫码登录。",
            details=details,
        )
    if source is None:
        return CheckResult(
            id=check_id,
            layer="platforms",
            status="warn",
            summary=f"{label}已登录且设备档案已持久化，尚未绑定专用收藏夹",
            fix=f"绑定 1 个{label}专用收藏夹以启用温和巡检。",
            details=details,
        )
    return CheckResult(
        id=check_id,
        layer="platforms",
        status="pass",
        summary=f"{label}专用收藏夹 `{collection_id}`、凭据与持久化设备档案正常",
        details=details,
    )


def check_healthz_payload(payload: Any, data_dir: Path) -> str | None:
    """Return a problem description if ``payload`` is not THIS let-dot-watch instance."""
    if not isinstance(payload, dict) or payload.get("service") != "let-dot-watch":
        return (
            "安全拦截：端口上运行的不是 let-dot-watch 服务（/healthz 缺少 service=let-dot-watch 标识），"
            "疑似端口冲突或劫持，已拒绝发送任何密钥"
        )
    remote_id = payload.get("instance_id")
    if remote_id is not None:
        expected_id = compute_instance_id(data_dir)
        if not isinstance(remote_id, str) or not constant_time_equals(remote_id, expected_id):
            return (
                "安全拦截：端口上运行的是另一套数据目录的 let-dot-watch 实例"
                f"（instance_id 不匹配，期望 {expected_id}），已拒绝发送任何密钥"
            )
    return None


def verify_healthz_identity(response: httpx.Response, data_dir: Path) -> str | None:
    """Validate a ``/healthz`` 200 response identity; ``None`` means it is our instance."""
    try:
        payload = response.json()
    except ValueError:
        payload = None
    return check_healthz_payload(payload, data_dir)


def _rpc_result(response: httpx.Response, request_id: int) -> dict[str, Any] | None:
    if response.status_code != 200:
        return None
    try:
        body = response.json()
    except ValueError:
        return None
    if (
        not isinstance(body, dict)
        or body.get("jsonrpc") != "2.0"
        or type(body.get("id")) is not int
        or body["id"] != request_id
        or "error" in body
        or not isinstance(body.get("result"), dict)
    ):
        return None
    return dict(body["result"])


async def _check_mcp(
    settings: Settings,
    store: SecretStore,
    *,
    server_url: str,
    probe_network: bool,
    strict_live: bool,
    transport: httpx.AsyncBaseTransport | None,
) -> CheckResult:
    if not probe_network:
        return CheckResult(
            id="mcp",
            layer="mcp",
            status="warn",
            summary="已跳过在线 /mcp/ 探测（--offline）",
            details={"server_url": server_url},
        )

    base = server_url.rstrip("/")
    try:
        mcp_key = store.get_mcp_key()
        ingest_key = store.get_ingest_key()
    except (SecretKeyMissing, SecretError):
        return CheckResult(
            id="mcp",
            layer="mcp",
            status="warn",
            summary="密钥未就绪，跳过 /mcp/ 鉴权探测",
            fix="先运行 `let-dot-watch setup` 生成密钥。",
        )

    init_body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "let-dot-watch-doctor", "version": "0.1.0"},
        },
    }
    headers_base = {"Accept": "application/json, text/event-stream"}

    try:
        async with httpx.AsyncClient(
            timeout=3.0, transport=transport, follow_redirects=False, trust_env=False
        ) as client:
            health = await client.get(f"{base}/healthz")
            if health.status_code != 200:
                return CheckResult(
                    id="mcp",
                    layer="mcp",
                    status="fail",
                    summary=f"服务 /healthz 返回异常状态 HTTP {health.status_code}",
                    fix="查看 `let-dot-watch serve` 或容器日志排查启动错误。",
                    details={"server_url": base, "healthz_status": health.status_code},
                )

            # Port-hijack guard: verify the responder IS this let-dot-watch instance
            # BEFORE any request carrying ingest.key / mcp.key is sent.
            identity_problem = verify_healthz_identity(health, settings.data_dir)
            if identity_problem is not None:
                return CheckResult(
                    id="mcp",
                    layer="mcp",
                    status="fail",
                    summary=identity_problem,
                    fix=(
                        "端口被其他进程或另一套 let-dot-watch 数据目录占用：请勿强杀未知进程，"
                        "改用 `--port <PORT>` 或核对 `--data-dir` / LET_DOT_WATCH_DATA_DIR。"
                    ),
                    details={
                        "server_url": base,
                        "healthz_status": health.status_code,
                        "port_conflict": True,
                    },
                )

            unauth = await client.post(f"{base}/mcp/", json=init_body, headers=headers_base)
            if unauth.status_code not in (401, 403):
                return CheckResult(
                    id="mcp",
                    layer="mcp",
                    status="fail",
                    summary=f"安全警报：未携带密钥访问 /mcp/ 未被拒绝（HTTP {unauth.status_code}）",
                    fix="检查 MCP ApiKeyGuard 配置，禁止裸露 /mcp/。",
                    details={"server_url": base, "unauth_status": unauth.status_code},
                )

            wrong_key = await client.post(
                f"{base}/mcp/",
                json=init_body,
                headers={**headers_base, "Authorization": f"Bearer {ingest_key}"},
            )
            if wrong_key.status_code not in (401, 403):
                return CheckResult(
                    id="mcp",
                    layer="mcp",
                    status="fail",
                    summary=f"安全警报：/mcp/ 接受了 ingest.key（HTTP {wrong_key.status_code}），破坏密钥隔离！",
                    fix="检查 ApiKeyGuard 与 SecretStore，严禁 ingest.key 访问 /mcp/。",
                    details={"server_url": base, "ingest_key_status": wrong_key.status_code},
                )

            authed = await client.post(
                f"{base}/mcp/",
                json=init_body,
                headers={**headers_base, "Authorization": f"Bearer {mcp_key}"},
            )
            if authed.status_code in (401, 403):
                return CheckResult(
                    id="mcp",
                    layer="mcp",
                    status="fail",
                    summary=f"/mcp/ 拒绝了本地 mcp.key（HTTP {authed.status_code}）",
                    fix="确认运行中的服务与当前 LET_DOT_WATCH_DATA_DIR 指向同一套 `/data/secrets/`。",
                    details={"server_url": base, "authed_status": authed.status_code},
                )
            init_result = _rpc_result(authed, 1)
            if (
                not init_result
                or not isinstance(init_result.get("protocolVersion"), str)
                or not init_result["protocolVersion"]
                or not isinstance(init_result.get("capabilities"), dict)
                or not isinstance(init_result.get("serverInfo"), dict)
            ):
                return CheckResult(
                    id="mcp",
                    layer="mcp",
                    status="fail",
                    summary=f"/mcp/ 初始化失败或 JSON-RPC 响应无效（HTTP {authed.status_code}）",
                    fix="查看服务日志定位 MCP 初始化异常。",
                    details={"server_url": base, "authed_status": authed.status_code},
                )
            listed = await client.post(
                f"{base}/mcp/",
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                headers={**headers_base, "Authorization": f"Bearer {mcp_key}"},
            )
            tools = (_rpc_result(listed, 2) or {}).get("tools")
            if not isinstance(tools, list) or not set(TOOL_NAMES).issubset(
                t["name"] for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)
            ):
                return CheckResult(
                    id="mcp",
                    layer="mcp",
                    status="fail",
                    summary=f"/mcp/ tools/list 失败或缺少必需工具（HTTP {listed.status_code}）",
                    fix="确认连接到正确版本的 let-dot-watch 服务。",
                    details={"server_url": base, "tools_status": listed.status_code},
                )
    except httpx.HTTPError as exc:
        return CheckResult(
            id="mcp",
            layer="mcp",
            status="fail" if strict_live else "warn",
            summary=f"本地 let-dot-watch 服务尚未运行或不可达（{base}：{type(exc).__name__}）",
            fix=_server_start_hint(),
            details={"server_url": base, "error": type(exc).__name__},
        )

    return CheckResult(
        id="mcp",
        layer="mcp",
        status="pass",
        summary=f"/healthz 正常，/mcp/ 鉴权、初始化与工具列表验证通过（{base}）",
        details={"server_url": base, "authed_status": authed.status_code},
    )


async def _check_tunnel(
    settings: Settings,
    store: SecretStore,
    *,
    tunnel_health_url: str,
    probe_network: bool,
    strict_live: bool,
    transport: httpx.AsyncBaseTransport | None,
) -> CheckResult:
    tunnel_env_path = settings.secrets_dir / TUNNEL_ENV_FILENAME
    has_openai = store.has_openai_key()
    env_vars = read_env_file(tunnel_env_path)
    dot_enabled = has_openai or bool(env_vars)
    prompt_ok = dot_prompt_is_complete(render_dot_prompt())

    details: dict[str, Any] = {
        "dot_enabled": dot_enabled,
        "pinned_image": TUNNEL_IMAGE,
        "tunnel_version": TUNNEL_VERSION,
        "dot_prompt_complete": prompt_ok,
        "health_url": tunnel_health_url,
    }
    if not prompt_ok:
        return CheckResult(
            id="tunnel",
            layer="mcp",
            status="fail",
            summary="内置 Dot 对话指令模板完整性校验失败",
            fix="检查 `let_dot_watch.setup.tunnel.render_dot_prompt`。",
            details=details,
        )

    if not dot_enabled:
        return CheckResult(
            id="tunnel",
            layer="mcp",
            status="pass",
            summary="未启用 ChatGPT Dot 隧道（本机模式正常；如需接入 Dot 运行 `let-dot-watch setup --dot`）",
            details=details,
        )

    missing_items: list[str] = []
    if not env_vars.get("CONTROL_PLANE_TUNNEL_ID"):
        missing_items.append(f"CONTROL_PLANE_TUNNEL_ID（{TUNNEL_ENV_FILENAME}）")
    if not has_openai:
        missing_items.append("openai.key")
    if missing_items:
        return CheckResult(
            id="tunnel",
            layer="mcp",
            status="warn",
            summary=f"已开启 Dot 模式，但缺少：{', '.join(missing_items)}",
            fix="运行 `let-dot-watch setup --dot` 补全 Tunnel ID 与 OpenAI Runtime Key（0600）。",
            details=details,
        )

    if not probe_network:
        return CheckResult(
            id="tunnel",
            layer="mcp",
            status="warn",
            summary="已跳过隧道在线探测（--offline）",
            details=details,
        )

    health = await probe_tunnel_health(tunnel_health_url, transport=transport)
    details["tunnel_status"] = health.status
    if health.ok:
        return CheckResult(
            id="tunnel",
            layer="mcp",
            status="pass",
            summary=f"OpenAI tunnel-client（{TUNNEL_VERSION} sha256 锁定）已就绪：{health.detail}",
            details=details,
        )
    if health.status == "alive":
        return CheckResult(
            id="tunnel",
            layer="mcp",
            status="fail" if strict_live else "warn",
            summary=health.detail,
            fix="检查 OpenAI 控制台中的 Tunnel ID 与 Runtime Key 权限（Tunnels Read + Use）。",
            details=details,
        )
    return CheckResult(
        id="tunnel",
        layer="mcp",
        status="fail" if strict_live else "warn",
        summary=f"tunnel-client 未启动或不可达（{health.detail}）",
        fix=_tunnel_start_hint(),
        details=details,
    )


async def _check_events(settings: Settings, store: SecretStore, *, db_ok: bool) -> CheckResult:
    if not db_ok:
        return CheckResult(
            id="events",
            layer="events",
            status="warn",
            summary="数据库未就绪，跳过 MCP Events 订阅与 Outbox 检查",
        )

    now = time.time()
    try:
        async with aiosqlite.connect(sqlite_readonly_uri(settings.db_path), uri=True) as conn:
            conn.row_factory = aiosqlite.Row
            cur = await conn.execute("SELECT * FROM mcp_subscriptions;")
            subs = [dict(r) for r in await cur.fetchall()]
            await cur.close()

            cur = await conn.execute(
                "SELECT state, COUNT(*) AS cnt FROM mcp_outbox GROUP BY state;"
            )
            outbox_counts = {str(r["state"]): int(r["cnt"]) for r in await cur.fetchall()}
            await cur.close()
    except Exception as exc:
        return CheckResult(
            id="events",
            layer="events",
            status="fail",
            summary=f"读取 MCP Events / Outbox 表失败：{type(exc).__name__}",
            fix="运行 `let-dot-watch setup` 修复数据库结构。",
        )

    invalid_ttl = [
        str(s["id"]) for s in subs if float(s["expires_at"]) <= float(s["renewed_at"])
    ]
    active_subs = [
        s
        for s in subs
        if s["event_name"] == "item.ready"
        and s["cancelled_at"] is None
        and float(s["expires_at"]) > now
    ]

    corrupt_subs: list[str] = []
    for sub in active_subs:
        sub_id = str(sub["id"])
        try:
            url = store.decrypt_field(
                bytes(sub["callback_url_enc"]),
                aad=subscription_aad(sub_id, "callback_url"),
            )
            secret = store.decrypt_field(
                bytes(sub["signing_secret_enc"]),
                aad=subscription_aad(sub_id, "signing_secret"),
            )
            validate_callback_url(url)
            signing_key(secret)
        except Exception:
            corrupt_subs.append(sub_id)

    failed_outbox = outbox_counts.get("failed", 0)
    retrying_outbox = outbox_counts.get("retrying", 0)
    pending_outbox = outbox_counts.get("pending", 0)
    details = {
        "total_subscriptions": len(subs),
        "active_subscriptions": len(active_subs),
        "outbox_counts": outbox_counts,
    }

    if invalid_ttl:
        return CheckResult(
            id="events",
            layer="events",
            status="fail",
            summary=f"发现违反不变量 I3（expires_at <= renewed_at）的订阅：{', '.join(invalid_ttl)}",
            fix="取消异常订阅并让 ChatGPT Dot 重新订阅。",
            details=details,
        )
    if corrupt_subs:
        return CheckResult(
            id="events",
            layer="events",
            status="fail",
            summary=f"{len(corrupt_subs)} 个活跃订阅的加密 Webhook/签名密钥校验失败",
            fix="确认 master.key 未变更，并让 ChatGPT Dot 重新建立事件订阅。",
            details=details,
        )
    if failed_outbox > 0:
        return CheckResult(
            id="events",
            layer="events",
            status="warn",
            summary=f"活跃订阅 {len(active_subs)} 个，但 Outbox 有 {failed_outbox} 条失败投递",
            fix="检查 NAS 出站 HTTPS 与 DNS 解析，或在 ChatGPT Dot 中重新启用事件通知。",
            details=details,
        )
    if len(active_subs) == 0:
        dot_enabled = store.has_openai_key() or (settings.secrets_dir / TUNNEL_ENV_FILENAME).is_file()
        return CheckResult(
            id="events",
            layer="events",
            status="warn" if dot_enabled else "pass",
            summary=(
                "尚无活跃的 ChatGPT Dot MCP Events 订阅（请在 Dot 中连接此 MCP 并启用 item.ready 通知）"
                if dot_enabled
                else "当前无活跃 MCP Events 订阅（本机模式正常）"
            ),
            details=details,
        )
    return CheckResult(
        id="events",
        layer="events",
        status="pass",
        summary=(
            f"{len(active_subs)} 个活跃 MCP Events 订阅（公网 HTTPS + HMAC 校验通过），"
            f"Outbox 待发 {pending_outbox} / 重试 {retrying_outbox}"
        ),
        details=details,
    )


def _read_max_thermal_c() -> float | None:
    thermal_root = Path("/sys/class/thermal")
    if not thermal_root.is_dir():
        return None
    temps: list[float] = []
    for zone in sorted(thermal_root.glob("thermal_zone*/temp")):
        try:
            raw = int(zone.read_text(encoding="utf-8").strip())
            if raw > 0:
                temps.append(raw / 1000.0)
        except (OSError, ValueError):
            continue
    return max(temps) if temps else None


async def _check_runtime(settings: Settings, *, db_ok: bool) -> CheckResult:
    cpus = os.cpu_count() or 1
    max_temp_c = _read_max_thermal_c()
    cache_bytes = 0
    if db_ok:
        try:
            async with aiosqlite.connect(sqlite_readonly_uri(settings.db_path), uri=True) as conn:
                cur = await conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM assets;")
                row = await cur.fetchone()
                await cur.close()
                cache_bytes = int(row[0]) if row else 0
        except Exception:
            cache_bytes = 0

    limit_mb = settings.media_cache_max_bytes / (1024 * 1024)
    used_mb = cache_bytes / (1024 * 1024)
    details: dict[str, Any] = {
        "cpu_count": cpus,
        "fast_lane_concurrency": settings.fast_lane_concurrency,
        "asr_concurrency": settings.asr_concurrency,
        "asr_num_threads": settings.asr_num_threads,
        "thermal_limit_c": settings.thermal_limit_mc / 1000.0,
        "current_max_temp_c": round(max_temp_c, 1) if max_temp_c is not None else None,
        "cache_used_bytes": cache_bytes,
        "cache_max_bytes": settings.media_cache_max_bytes,
    }

    temp_str = f"当前最高温度 {max_temp_c:.1f}°C" if max_temp_c is not None else "温控传感器仅 Linux 可读"
    if cache_bytes > settings.media_cache_max_bytes:
        return CheckResult(
            id="runtime",
            layer="runtime",
            status="warn",
            summary=f"媒体缓存 {used_mb:.1f} MB 超过上限 {limit_mb:.0f} MB（服务运行后自动 LRU 清理）",
            fix="启动 `let-dot-watch serve` 自动按 LRU 清理旧音视频缓存（不会删除文字稿）。",
            details=details,
        )
    if max_temp_c is not None and max_temp_c >= settings.thermal_limit_mc / 1000.0:
        return CheckResult(
            id="runtime",
            layer="runtime",
            status="warn",
            summary=f"CPU 温度 {max_temp_c:.1f}°C 已触及 85°C 温控线，后台 ASR 会自动冷却 30s",
            fix="检查零刻 ME mini / NAS 散热风道。",
            details=details,
        )
    return CheckResult(
        id="runtime",
        layer="runtime",
        status="pass",
        summary=(
            f"{cpus} 核 CPU（快车道 {settings.fast_lane_concurrency} / ASR {settings.asr_num_threads} 线程），"
            f"媒体缓存 {used_mb:.1f}/{limit_mb:.0f} MB，{temp_str}"
        ),
        details=details,
    )


async def run_doctor(
    settings: Settings,
    *,
    server_url: str | None = None,
    tunnel_health_url: str | None = None,
    probe_network: bool = True,
    strict_live: bool = False,
    http_transport: httpx.AsyncBaseTransport | None = None,
    tunnel_transport: httpx.AsyncBaseTransport | None = None,
) -> DoctorReport:
    """Run all layered diagnostics and return a structured :class:`DoctorReport`."""
    store = SecretStore(settings.secrets_dir)

    host = "127.0.0.1" if settings.host in {"0.0.0.0", "::", ""} else settings.host
    resolved_server = server_url or f"http://{host}:{settings.port}"
    resolved_tunnel = tunnel_health_url or (
        COMPOSE_HEALTH_URL if in_container() else NATIVE_HEALTH_URL
    )

    checks: list[CheckResult] = []
    sqlite_res, db_ok = await _check_sqlite(settings)
    checks.append(sqlite_res)
    checks.append(_check_secrets(settings))
    checks.append(_check_ffmpeg())
    checks.append(_check_asr(settings))
    checks.append(await _check_browser())

    sources = await _load_sources(settings) if db_ok else {}
    for platform in SUPPORTED_PLATFORMS:
        checks.append(_check_single_platform(platform, settings, store, sources.get(platform)))

    checks.append(
        await _check_mcp(
            settings,
            store,
            server_url=resolved_server,
            probe_network=probe_network,
            strict_live=strict_live,
            transport=http_transport,
        )
    )
    checks.append(
        await _check_tunnel(
            settings,
            store,
            tunnel_health_url=resolved_tunnel,
            probe_network=probe_network,
            strict_live=strict_live,
            transport=tunnel_transport,
        )
    )
    checks.append(await _check_events(settings, store, db_ok=db_ok))
    checks.append(await _check_runtime(settings, db_ok=db_ok))

    return DoctorReport(
        checks=tuple(checks),
        hardware_note=HARDWARE_NOTE,
        platform=host_os_name(),
        data_dir=str(settings.data_dir),
        strict_live=strict_live,
    )


__all__ = [
    "HARDWARE_NOTE",
    "LOCAL_CORE_CHECKS",
    "REQUIRED_TABLES",
    "CheckResult",
    "CheckStatus",
    "DoctorReport",
    "check_healthz_payload",
    "host_os_name",
    "run_doctor",
    "verify_healthz_identity",
]
