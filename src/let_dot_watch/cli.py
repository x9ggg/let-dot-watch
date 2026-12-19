"""Typer CLI entrypoint (`let-dot-watch`) for setup, login, bind, download-model, serve, ingest, doctor, status, and release."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import shutil
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Final, TextIO, cast
from urllib.parse import parse_qs, urlsplit

import aiosqlite
import click
import httpx
import structlog
import typer

from let_dot_watch.auth.manager import AuthManager
from let_dot_watch.auth.youtube_oauth import TESTING_TRAP_WARNING_ZH
from let_dot_watch.bootstrap.runner import (
    EXIT_SECURITY_FAIL,
    EXIT_SERVICE_FAIL,
    BootstrapOptions,
    BootstrapReport,
    instance_command,
    probe_local_instance,
    run_bootstrap,
    server_url_for,
)
from let_dot_watch.config import (
    SUPPORTED_PLATFORMS,
    SecretError,
    SecretKeyMissing,
    SecretStore,
    Settings,
    configure_logging,
)
from let_dot_watch.db import Database
from let_dot_watch.net_guard import NetGuardError, extract_first_url, is_numeric_hashtag
from let_dot_watch.platforms.paths import configure_console_utf8, sqlite_readonly_uri
from let_dot_watch.platforms.security import safe_chmod
from let_dot_watch.service.base import ServiceError, ServiceManager, ServiceSpec
from let_dot_watch.service.manager import get_service_manager
from let_dot_watch.setup.doctor import DoctorReport, host_os_name, run_doctor
from let_dot_watch.setup.models import (
    ModelDownloadError,
    download_sensevoice_model,
    resolve_model_url,
)
from let_dot_watch.setup.systemd import (
    UnitOptions,
    compose_commands,
    in_container,
    systemctl_commands,
    write_units,
)
from let_dot_watch.setup.tunnel import (
    COMPOSE_MCP_URL,
    TUNNEL_ENV_FILENAME,
    TUNNEL_HEALTH_PORT,
    TUNNEL_IMAGE,
    TUNNEL_PROFILE_FILENAME,
    TunnelInstallError,
    find_tunnel_client,
    install_native_binary,
    read_env_file,
    render_dot_prompt,
    render_tunnel_env,
    render_tunnel_profile,
    write_secret_file,
)
from let_dot_watch.sources import (
    InvalidSourceURLError,
    Platform,
    UnsupportedCollectionError,
    parse_any_url,
    validate_youtube_playlist_id,
)

app = typer.Typer(
    name="let-dot-watch",
    help="let-dot-watch 个人 NAS 内容处理站：YouTube / B 站 / 小红书 / 抖音 → 完整文字稿 → ChatGPT Dot。",
    no_args_is_help=True,
)
service_app = typer.Typer(
    name="service",
    help="管理用户级后台服务（macOS LaunchAgent / Windows 任务计划程序 / Linux systemd --user）。",
    no_args_is_help=True,
)
app.add_typer(service_app, name="service")

_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"localhost", "127.0.0.1", "::1"})


def _ensure_utf8_console() -> None:
    """Reconfigure non-UTF-8 consoles (e.g. Windows GBK) so CJK output never crashes."""
    for stream in (sys.stdout, sys.stderr):
        encoding = str(getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if encoding and encoding != "utf8":
            configure_console_utf8()
            return


_ensure_utf8_console()


@app.callback()
def _main_callback() -> None:
    """let-dot-watch 命令行入口。"""
    _ensure_utf8_console()


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").strip("[]").lower()
    if host in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _load_settings(
    data_dir: Path | None = None,
    *,
    host: str | None = None,
    port: int | None = None,
) -> Settings:
    settings = Settings.from_env(data_dir=data_dir)
    updates: dict[str, Any] = {}
    if host is not None:
        updates["host"] = host
    if port is not None:
        updates["port"] = port
    return settings.model_copy(update=updates) if updates else settings


def _default_server_url(settings: Settings) -> str:
    return server_url_for(settings)


def _format_ts(ts: float | None) -> str:
    if ts is None:
        return "-"
    return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")


def _format_timing(raw: Any) -> str:
    data: dict[str, Any] = {}
    if isinstance(raw, dict):
        data = raw
    elif isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            data = {}
    if not data:
        return "-"
    parts: list[str] = []
    if "t1_ms" in data:
        parts.append(f"T1={data['t1_ms']}ms")
    if "t2_ms" in data:
        parts.append(f"T2={data['t2_ms']}ms")
    if "t3_total_ms" in data:
        parts.append(f"T3={data['t3_total_ms']}ms")
    if "lane" in data:
        parts.append(f"[{data['lane']}]")
    return " ".join(parts) if parts else "-"


def _render_client_guides(settings: Settings, store: SecretStore, *, dot: bool = False) -> str:
    base = (settings.public_base_url or _default_server_url(settings)).rstrip("/")
    ingest_path = store.ingest_key_path
    reveal_cmd = (
        f'Get-Content "{ingest_path}"'
        if host_os_name() == "windows"
        else f'cat "{ingest_path}"'
    )
    tunnel_runner = (
        "mcp-tunnel 容器"
        if in_container()
        else "后台 tunnel-client（`let-dot-watch up --dot` 托管）"
    )
    mcp_line = (
        f"  Dot MCP  : 在 ChatGPT 插件/连接器设置中选择「No Auth」（{tunnel_runner}会自动读取私有权限的 "
        f"`{store.mcp_key_path}` 注入 X-API-Key，并用 `{store.openai_key_path}` 认证控制面）\n"
        if dot
        else ""
    )
    return (
        "--- Chrome 扩展「交给 Dot」与 iOS 快捷指令配置（严禁泄露密钥到日志）---\n"
        f"  接口地址 : POST {base}/api/ingest\n"
        f"  鉴权标头 : Authorization: Bearer <请在本机终端运行 `{reveal_cmd}` 手动复制>\n"
        '  请求正文 : {"url": "<当前网页链接或小红书/抖音分享文案>"}\n'
        f"{mcp_line}"
        "  Chrome   : chrome://extensions → 开启开发者模式 → 加载已解压扩展 `extension/`\n"
        "  iOS      : 快捷指令接收「URL/文本」→ 获取 URL 内容 (POST JSON) → 填写上方地址与标头\n"
    )


def _next_step_commands(settings: Settings, *, dot: bool) -> list[str]:
    if in_container():
        return compose_commands(dot=dot)[1:]
    windows = host_os_name() == "windows"
    args = ["up", "--dot"] if dot else ["up"]
    return [
        instance_command(settings, *args, windows=windows),
        instance_command(settings, "doctor", "--json", "--strict", windows=windows),
    ]


def _prompt_optional(
    prompt_text: str, *, hide_input: bool = False, non_interactive: bool = False
) -> str:
    """Prompt for optional input; never block on /dev/tty when stdin is non-interactive."""
    if non_interactive:
        # Strictly never touch stdin in non-interactive (automation/agent) mode.
        return ""
    if not sys.stdin.isatty():
        # Non-TTY stdin (e.g. piped input, CliRunner, or /dev/null): read a line directly
        # without invoking getpass (which opens /dev/tty and would hang in headless shells).
        try:
            return sys.stdin.readline().strip()
        except (OSError, EOFError):
            return ""
    try:
        value: str = typer.prompt(
            prompt_text,
            default="",
            hide_input=hide_input,
            show_default=False,
        )
    except (click.Abort, EOFError):
        return ""
    return value.strip()


async def _init_storage(settings: Settings) -> dict[str, Any]:
    settings.ensure_dirs()
    db = Database(settings.db_path)
    info = await db.init()
    await db.close()
    return info


@app.command()
def setup(
    youtube: Annotated[
        bool,
        typer.Option("--youtube", help="在本机交互式配置私有播放列表所需的 Google OAuth 客户端。"),
    ] = False,
    dot: Annotated[
        bool,
        typer.Option("--dot/--no-dot", help="配置 ChatGPT Dot 隧道并输出即用对话指令。"),
    ] = False,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="数据目录（默认读取 LET_DOT_WATCH_DATA_DIR 或平台标准用户数据目录）。"),
    ] = None,
    host: Annotated[str | None, typer.Option("--host", help="本机服务监听地址。")] = None,
    port: Annotated[int | None, typer.Option("--port", min=1, max=65535)] = None,
    tunnel_id: Annotated[
        str | None,
        typer.Option("--tunnel-id", help="OpenAI Tunnel ID（非敏感标识，如 tunnel_xxx）。"),
    ] = None,
    openai_key_stdin: Annotated[
        bool,
        typer.Option("--openai-key-stdin", help="从标准输入读取 OpenAI Runtime Key（避免出现在命令行参数中）。"),
    ] = False,
    install_tunnel: Annotated[
        bool,
        typer.Option("--install-tunnel/--no-install-tunnel", help="下载并校验官方 tunnel-client 原生二进制（macOS / Windows / Linux）。"),
    ] = False,
    tunnel_bin_dir: Annotated[
        Path | None,
        typer.Option("--tunnel-bin-dir", help="原生 tunnel-client 安装目录（默认 <data_dir>/bin）。"),
    ] = None,
    systemd_dir: Annotated[
        Path | None,
        typer.Option("--systemd-dir", help="生成原生 Linux systemd unit 文件的目标目录。"),
    ] = None,
    print_prompt: Annotated[
        bool,
        typer.Option("--print-prompt", help="仅打印可复制的 ChatGPT Dot 对话指令后退出。"),
    ] = False,
    non_interactive: Annotated[
        bool,
        typer.Option("--non-interactive", help="跳过交互式输入（适用于脚本/自动化初始化）。"),
    ] = False,
) -> None:
    """初始化 /data、生成 0600 隔离密钥、可选配置 Dot 隧道并打印即用指南。"""
    if print_prompt:
        typer.echo(render_dot_prompt())
        return
    if youtube and (non_interactive or not sys.stdin.isatty()):
        typer.echo("请在自己的交互式终端运行 setup --youtube。", err=True)
        raise typer.Exit(code=30)

    settings = _load_settings(data_dir, host=host, port=port)
    resolved_bin_dir = tunnel_bin_dir if tunnel_bin_dir is not None else settings.bin_dir
    db_info = asyncio.run(_init_storage(settings))

    store = SecretStore(settings.secrets_dir)
    created = store.ensure_keys()

    typer.secho("✓ 数据目录与 SQLite WAL 数据库初始化完成", fg=typer.colors.GREEN)
    typer.echo(
        f"  数据目录 : {settings.data_dir}\n"
        f"  数据库   : {db_info['db_path']} (SQLite {db_info['sqlite_version']}, {db_info['journal_mode']})"
    )
    key_summary = ", ".join(
        f"{name}({'新建' if is_new else '保留'})" for name, is_new in created.items()
    )
    typer.echo(f"  0600 密钥: {key_summary}（位于 {store.secrets_dir}，权限 0600，绝不输出明文）")

    if youtube:
        typer.echo("在 Google Cloud 为 Web 应用登记固定回调地址，使用打开登录页的同一域名和端口。")
        typer.echo(f"  本机示例 http://127.0.0.1:{settings.port}/login/oauth/callback")
        client_id = _prompt_optional("Google OAuth Client ID", hide_input=True)
        client_secret = _prompt_optional("Google OAuth Client Secret", hide_input=True)
        if not client_id or not client_secret:
            typer.echo("凭据不完整，未修改 YouTube 配置。", err=True)
            raise typer.Exit(code=30)
        store.save_youtube_client(client_id, client_secret)
        login_cmd = instance_command(
            settings, "login", "youtube", windows=host_os_name() == "windows"
        )
        if in_container():
            login_cmd = "docker compose -f docker/compose.yml exec let-dot-watch let-dot-watch login youtube"
        typer.echo(f"已加密保存 OAuth 配置。请在自己的终端运行 `{login_cmd}` 完成授权。")
        if not dot:
            return

    if dot:
        if openai_key_stdin:
            raw_key = sys.stdin.readline().strip()
            if raw_key:
                store.set_openai_key(raw_key)
                typer.secho("✓ 已从标准输入安全保存 OpenAI Runtime Key（0600）", fg=typer.colors.GREEN)
        elif not store.has_openai_key() and not non_interactive:
            entered = _prompt_optional(
                "请输入 OpenAI Runtime Key（留空跳过，稍后可重跑 `let-dot-watch setup --dot`）",
                hide_input=True,
                non_interactive=non_interactive,
            )
            if entered:
                store.set_openai_key(entered)
                typer.secho("✓ 已将 OpenAI Runtime Key 以 0600 权限存入 secrets/openai.key", fg=typer.colors.GREEN)

        tunnel_env_path = settings.secrets_dir / TUNNEL_ENV_FILENAME
        existing_env = read_env_file(tunnel_env_path)
        resolved_tunnel_id = (tunnel_id or existing_env.get("CONTROL_PLANE_TUNNEL_ID") or "").strip()
        if not resolved_tunnel_id and not non_interactive:
            resolved_tunnel_id = _prompt_optional(
                "请输入 OpenAI Tunnel ID（例如 tunnel_xxx，留空可稍后配置）",
                hide_input=False,
                non_interactive=non_interactive,
            )

        saved_openai_key = store.get_openai_key()
        if resolved_tunnel_id:
            container_mode = in_container()
            mcp_url = COMPOSE_MCP_URL if container_mode else f"{server_url_for(settings)}/mcp/"
            health_addr = (
                f"0.0.0.0:{TUNNEL_HEALTH_PORT}"
                if container_mode
                else f"127.0.0.1:{TUNNEL_HEALTH_PORT}"
            )
            env_text = render_tunnel_env(
                tunnel_id=resolved_tunnel_id,
                mcp_url=mcp_url,
                health_addr=health_addr,
            )
            write_secret_file(tunnel_env_path, env_text)
            profile_path = settings.secrets_dir / TUNNEL_PROFILE_FILENAME
            write_secret_file(
                profile_path,
                render_tunnel_profile(
                    tunnel_id=resolved_tunnel_id,
                    mcp_url=mcp_url,
                    openai_key_path=store.openai_key_path,
                    mcp_key_path=store.mcp_key_path,
                    health_addr=health_addr,
                ),
            )
            safe_chmod(tunnel_env_path, 0o600)
            safe_chmod(profile_path, 0o600)
            typer.secho(
                f"✓ 已生成私有权限隧道配置文件：{tunnel_env_path} 与 {profile_path}"
                f"（仅含 Tunnel ID；密钥通过 file: 只读引用，官方镜像锁定 {TUNNEL_IMAGE}）",
                fg=typer.colors.GREEN,
            )
        if not saved_openai_key:
            typer.secho(
                "! 尚未保存 OpenAI Runtime Key；拿到 Key 后重跑 `let-dot-watch setup --dot` 写入 0600 secrets/openai.key。",
                fg=typer.colors.YELLOW,
            )

        if install_tunnel:
            try:
                bin_path = install_native_binary(resolved_bin_dir)
            except TunnelInstallError as exc:
                typer.secho(f"✗ 安装原生 tunnel-client 失败：{exc}", fg=typer.colors.RED, err=True)
                raise typer.Exit(code=1) from exc
            typer.secho(f"✓ 已校验 sha256 并安装 tunnel-client：{bin_path}", fg=typer.colors.GREEN)

    if systemd_dir is not None:
        let_dot_watch_bin = Path(shutil.which("let-dot-watch") or sys.argv[0])
        opts = UnitOptions(
            let_dot_watch_bin=let_dot_watch_bin,
            data_dir=settings.data_dir,
            host=settings.host,
            port=settings.port,
            tunnel_bin=find_tunnel_client(settings.data_dir, explicit=resolved_bin_dir / "tunnel-client")
            or resolved_bin_dir / "tunnel-client",
        )
        written = write_units(systemd_dir, opts, with_tunnel=dot)
        typer.secho(
            f"✓ 已生成 systemd 单元：{', '.join(str(p) for p in written)}",
            fg=typer.colors.GREEN,
        )
        for cmd in systemctl_commands(with_tunnel=dot):
            typer.echo(f"  $ {cmd}")

    typer.echo("")
    typer.echo(_render_client_guides(settings, store, dot=dot))

    if dot:
        typer.echo("=== 复制以下指令粘贴到 ChatGPT Dot ===")
        typer.echo(render_dot_prompt())
        typer.echo("=== 以上为 Dot 完整指令 ===")

    typer.secho(f"提示（YouTube）：{TESTING_TRAP_WARNING_ZH}", fg=typer.colors.YELLOW)
    typer.echo("\n下一步建议：")
    for cmd in _next_step_commands(settings, dot=dot):
        typer.echo(f"  $ {cmd}")


@app.command()
def login(
    platform: Annotated[
        str,
        typer.Argument(help="要登录的平台：youtube | bilibili | xhs | douyin"),
    ],
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="供手机/电脑浏览器访问的 NAS 地址（如 http://192.168.1.10:8000）。"),
    ] = None,
    server_url: Annotated[
        str | None,
        typer.Option("--server-url", help="本地运行中的 let-dot-watch 服务地址（默认 http://127.0.0.1:8000）。"),
    ] = None,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="数据目录（默认读取 LET_DOT_WATCH_DATA_DIR 或平台标准用户数据目录）。"),
    ] = None,
) -> None:
    """为指定平台生成一次性、10 分钟有效的临时网页扫码/授权链接。"""
    normalized = platform.strip().lower()
    if normalized not in SUPPORTED_PLATFORMS:
        typer.secho(
            f"✗ 不支持的平台：{platform!r}（仅支持 {', '.join(SUPPORTED_PLATFORMS)}）",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)

    settings = _load_settings(data_dir)
    settings.ensure_dirs()
    store = SecretStore(settings.secrets_dir)
    store.ensure_keys()

    resolved_server = (server_url or _default_server_url(settings)).rstrip("/")
    resolved_base = (base_url or settings.public_base_url or resolved_server).rstrip("/")

    live_data: dict[str, Any] | None = None
    try:
        mcp_key = store.get_mcp_key()
        with httpx.Client(
            timeout=5.0,
            follow_redirects=False,
            trust_env=not _is_loopback_url(resolved_server),
        ) as client:
            resp = client.post(
                f"{resolved_server}/api/login/sessions",
                headers={"Authorization": f"Bearer {mcp_key}"},
                json={"platform": normalized, "base_url": resolved_base},
            )
            if 200 <= resp.status_code < 300:
                parsed = resp.json()
                if isinstance(parsed, dict) and isinstance(parsed.get("url"), str):
                    live_data = parsed
            elif resp.status_code in (401, 403):
                typer.secho(
                    f"✗ 运行中的服务拒绝创建登录会话（HTTP {resp.status_code}），请检查 LET_DOT_WATCH_DATA_DIR 与密钥是否一致。",
                    fg=typer.colors.RED,
                    err=True,
                )
                raise typer.Exit(code=1)
    except httpx.HTTPError:
        live_data = None

    if live_data is not None:
        link_url = str(live_data["url"])
        expires_at = float(live_data.get("expires_at", time.time() + settings.login_session_ttl_sec))
        idle_sec = int(live_data.get("idle_timeout_sec", settings.login_idle_timeout_sec))
        typer.secho(f"✓ 已为 {normalized} 创建一次性临时登录链接：", fg=typer.colors.GREEN)
        typer.echo(f"  {link_url}")
        typer.echo(
            f"  有效期至：{_format_ts(expires_at)}（最长 10 分钟，无操作 {idle_sec} 秒或登录成功后自动销毁；仅限私网/回环/VPN 访问）"
        )
    else:
        manager = AuthManager(settings=settings, secret_store=store)
        link = manager.create_session(cast(Platform, normalized), base_url=resolved_base)
        typer.secho(
            f"! 未连接到运行中的 let-dot-watch 服务（{resolved_server}），以下为离线预览链接：",
            fg=typer.colors.YELLOW,
        )
        typer.echo(f"  {link.url}")
        typer.echo(
            "  请先启动 `let-dot-watch up`（或 `let-dot-watch serve` / `docker compose up -d`），然后重新执行 `let-dot-watch login "
            f"{normalized}` 以由在线服务托管扫码会话。"
        )

    if normalized == "youtube":
        typer.secho(f"\n提醒：{TESTING_TRAP_WARNING_ZH}", fg=typer.colors.YELLOW)
        typer.echo("  另外：YouTube 禁止绑定官方「稍后观看 WL」，请使用自定义专用播放列表。")
    elif normalized in {"xhs", "douyin"}:
        typer.echo(
            f"\n说明：打开临时网页后可直接扫码及拖动滑块；完成后立即关闭浏览器进程（空闲 0 内存），"
            f"设备档案永久保留在 {settings.profiles_dir / normalized}。"
        )


@app.command()
def serve(
    host: Annotated[
        str | None,
        typer.Option(
            "--host",
            help="监听地址（默认读取 LET_DOT_WATCH_HOST，否则仅回环 127.0.0.1；容器内传 0.0.0.0）。",
        ),
    ] = None,
    port: Annotated[
        int | None,
        typer.Option(
            "--port", min=1, max=65535, help="监听端口（默认读取 LET_DOT_WATCH_PORT，否则 8000）。"
        ),
    ] = None,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="数据目录（默认读取 LET_DOT_WATCH_DATA_DIR 或平台标准用户数据目录）。"),
    ] = None,
) -> None:
    """以严格单 Worker 模式启动 Uvicorn（FastAPI + MCP + 进程内流水线）。"""
    settings = _load_settings(data_dir, host=host, port=port)
    _run_server(settings)


def _run_server(settings: Settings) -> None:
    import uvicorn

    from let_dot_watch.app import create_app

    settings.ensure_dirs()
    SecretStore(settings.secrets_dir).ensure_keys()
    configure_logging(settings.log_level)

    asgi_app = create_app(settings)
    uvicorn.run(
        asgi_app,
        host=settings.host,
        port=settings.port,
        workers=1,
        log_level=settings.log_level.lower(),
        # Never log request lines: `/login/{session_id}?token=...` must not reach access logs.
        access_log=False,
    )


async def _ingest_local_db(settings: Settings, raw_input: str) -> dict[str, Any]:
    extracted = extract_first_url(raw_input) or raw_input.strip()
    parsed = parse_any_url(extracted)

    settings.ensure_dirs()
    db = Database(settings.db_path)
    await db.init()
    try:
        now = time.time()
        existing = await db.get_item_by_key(parsed.platform, parsed.content_id, parsed.part_id)
        if existing is not None and existing["status"] == "ready":
            return {
                "item_id": int(existing["id"]),
                "job_id": None,
                "platform": str(existing["platform"]),
                "content_id": str(existing["content_id"]),
                "part_id": str(existing["part_id"]),
                "url": str(existing["url"]),
                "status": "ready",
                "priority": int(existing["priority"]),
                "duplicate": True,
            }

        item = await db.upsert_item(
            platform=parsed.platform,
            content_id=parsed.content_id,
            part_id=parsed.part_id,
            url=parsed.canonical_url,
            source_type="share",
            priority=0,
            status="queued",
            timing_json=None if (existing and existing.get("timing_json")) else {"t0_ingested": now},
            now=now,
        )
        item_id = int(item["id"])
        queued_transcribe = await db.list_jobs(state="queued", stage="transcribe")
        running_transcribe = await db.list_jobs(state="running", stage="transcribe")
        has_active_transcribe = any(
            int(j["item_id"]) == item_id
            for j in (*queued_transcribe, *running_transcribe)
            if j["item_id"] is not None
        )
        if has_active_transcribe:
            job = await db.enqueue_job(item_id=item_id, stage="transcribe", priority=0, now=now)
        else:
            job = await db.enqueue_job(item_id=item_id, stage="extract", priority=0, now=now)
        job_id: int | None = int(job["id"])
        return {
            "item_id": item_id,
            "job_id": job_id,
            "platform": str(item["platform"]),
            "content_id": str(item["content_id"]),
            "part_id": str(item["part_id"]),
            "url": str(item["url"]),
            "status": str(item["status"]),
            "priority": int(item["priority"]),
            "duplicate": existing is not None,
        }
    finally:
        await db.close()


@app.command()
def ingest(
    url_or_share_text: Annotated[
        str,
        typer.Argument(help="视频/笔记链接，或小红书/抖音带文案的分享文本。"),
    ],
    server_url: Annotated[
        str | None,
        typer.Option("--server-url", help="运行中的 let-dot-watch 服务地址（不可达时自动降级写入本地 DB）。"),
    ] = None,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="数据目录（默认读取 LET_DOT_WATCH_DATA_DIR 或平台标准用户数据目录）。"),
    ] = None,
    local_only: Annotated[
        bool,
        typer.Option("--local-only", help="跳过 HTTP API，直接以 priority=0 写入本地 SQLite 队列。"),
    ] = False,
) -> None:
    """以最高优先级（priority=0 急单）提交链接或分享文案，跳过本地初筛。"""
    settings = _load_settings(data_dir)
    store = SecretStore(settings.secrets_dir)

    if not local_only:
        resolved_server = (server_url or _default_server_url(settings)).rstrip("/")
        try:
            ingest_key = store.get_ingest_key()
            with httpx.Client(
                timeout=10.0,
                follow_redirects=False,
                trust_env=not _is_loopback_url(resolved_server),
            ) as client:
                resp = client.post(
                    f"{resolved_server}/api/ingest",
                    headers={"Authorization": f"Bearer {ingest_key}"},
                    json={"url": url_or_share_text},
                )
            if resp.status_code in (200, 201, 202, 409):
                body = resp.json()
                dup = bool(body.get("duplicate") or resp.status_code == 409)
                label = "已在库中/队列中" if dup else "已通过本地 API 急单入队（priority=0）"
                typer.secho(
                    f"✓ {label}：item_id={body.get('item_id')} "
                    f"platform={body.get('platform')} status={body.get('status')}",
                    fg=typer.colors.GREEN,
                )
                return
            if resp.status_code in (400, 401, 403, 422):
                typer.secho(
                    f"✗ API 拒绝提交（HTTP {resp.status_code}）：{resp.text}",
                    fg=typer.colors.RED,
                    err=True,
                )
                raise typer.Exit(code=1)
        except (SecretKeyMissing, SecretError, httpx.HTTPError):
            pass

    try:
        result = asyncio.run(_ingest_local_db(settings, url_or_share_text))
    except (InvalidSourceURLError, UnsupportedCollectionError, NetGuardError) as exc:
        typer.secho(f"✗ 无法识别有效链接：{exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    label = "已存在（优先度已同步）" if result["duplicate"] else "已直接写入本地队列（priority=0 急单）"
    typer.secho(
        f"✓ {label}：item_id={result['item_id']} "
        f"platform={result['platform']} content_id={result['content_id']} status={result['status']}",
        fg=typer.colors.GREEN,
    )


def _print_doctor_human(report: DoctorReport) -> None:
    color_map = {
        "pass": (typer.colors.GREEN, "PASS"),
        "warn": (typer.colors.YELLOW, "WARN"),
        "fail": (typer.colors.RED, "FAIL"),
    }
    typer.echo("let-dot-watch 分层端到端体检（let-dot-watch doctor）")
    typer.echo(report.hardware_note)
    typer.echo("-" * 72)
    for check in report.checks:
        color, badge = color_map[check.status]
        typer.secho(f"[{badge}] {check.id:<18} {check.summary}", fg=color)
        if check.fix:
            typer.echo(f"       修复建议：{check.fix}")
    typer.echo("-" * 72)
    counts = report.counts
    summary_color = (
        typer.colors.RED
        if not report.ok
        else (typer.colors.YELLOW if counts["warn"] > 0 else typer.colors.GREEN)
    )
    typer.secho(
        f"汇总：{counts['pass']} 通过 / {counts['warn']} 警告 / {counts['fail']} 失败",
        fg=summary_color,
    )
    if report.strict_live and not report.ok:
        typer.secho("严格自检未通过，请核对上面的失败或未就绪项目。", fg=typer.colors.RED)


@app.command()
def doctor(
    json_output: Annotated[
        bool,
        typer.Option("--json", help="以 JSON 格式输出结构化诊断结果。"),
    ] = False,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="数据目录（默认读取 LET_DOT_WATCH_DATA_DIR 或平台标准用户数据目录）。"),
    ] = None,
    server_url: Annotated[
        str | None,
        typer.Option("--server-url", help="待探测的 let-dot-watch HTTP 地址。"),
    ] = None,
    tunnel_url: Annotated[
        str | None,
        typer.Option("--tunnel-url", help="待探测的 tunnel-client 健康检查地址。"),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option("--offline", help="仅检查本地数据库/密钥/媒体/平台配置，不做网络探测。"),
    ] = False,
    strict: Annotated[
        bool,
        typer.Option("--strict", help="验证在线服务。已配置 Dot 时还要求隧道和 item.ready 订阅就绪。"),
    ] = False,
) -> None:
    """分层端到端诊断：SQLite/WAL、0600 密钥隔离、FFmpeg/ASR、四平台、MCP/隧道、Events。"""
    settings = _load_settings(data_dir)
    report = asyncio.run(
        run_doctor(
            settings,
            server_url=server_url,
            tunnel_health_url=tunnel_url,
            probe_network=not offline,
            strict_live=strict,
        )
    )
    if json_output:
        typer.echo(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        _print_doctor_human(report)

    if not report.ok:
        raise typer.Exit(code=1)


async def _collect_status(settings: Settings, *, limit: int) -> dict[str, Any]:
    now = time.time()
    async with aiosqlite.connect(sqlite_readonly_uri(settings.db_path), uri=True) as conn:
        conn.row_factory = aiosqlite.Row

        cur = await conn.execute("SELECT * FROM sources ORDER BY id ASC;")
        sources = [dict(r) for r in await cur.fetchall()]
        await cur.close()

        source_views: list[dict[str, Any]] = []
        for src in sources:
            cur = await conn.execute(
                "SELECT COUNT(*) FROM seen_items WHERE source_id = ?;",
                (int(src["id"]),),
            )
            seen_row = await cur.fetchone()
            await cur.close()
            seen_count = int(seen_row[0]) if seen_row else 0
            source_views.append(
                {
                    "platform": src["platform"],
                    "collection_id": src["collection_id"],
                    "label": src["label"],
                    "enabled": bool(src["enabled"]),
                    "auth_state": src["auth_state"],
                    "baseline_at": src["baseline_at"],
                    "last_scan_at": src["last_scan_at"],
                    "next_run_at": src["next_run_at"],
                    "consecutive_fails": int(src["consecutive_fails"]),
                    "seen_count": seen_count,
                }
            )

        cur = await conn.execute(
            "SELECT * FROM items ORDER BY updated_at DESC, id DESC LIMIT ?;",
            (max(1, int(limit)),),
        )
        recent_items = [dict(r) for r in await cur.fetchall()]
        await cur.close()

        cur = await conn.execute("SELECT COALESCE(SUM(size_bytes), 0), COUNT(*) FROM assets;")
        asset_row = await cur.fetchone()
        await cur.close()
        cache_bytes = int(asset_row[0]) if asset_row else 0
        asset_count = int(asset_row[1]) if asset_row else 0

        cur = await conn.execute(
            "SELECT COUNT(*) FROM mcp_subscriptions WHERE cancelled_at IS NULL AND expires_at > ?;",
            (now,),
        )
        sub_row = await cur.fetchone()
        await cur.close()
        active_subs_count = int(sub_row[0]) if sub_row else 0

        cur = await conn.execute(
            "SELECT stage, state, priority, COUNT(*) AS cnt FROM jobs GROUP BY stage, state, priority;"
        )
        queue_rows = [dict(r) for r in await cur.fetchall()]
        await cur.close()

        cur = await conn.execute("SELECT status, COUNT(*) AS cnt FROM items GROUP BY status;")
        item_status_counts = {str(r["status"]): int(r["cnt"]) for r in await cur.fetchall()}
        await cur.close()

        cur = await conn.execute("SELECT state, COUNT(*) AS cnt FROM mcp_outbox GROUP BY state;")
        outbox_counts = {str(r["state"]): int(r["cnt"]) for r in await cur.fetchall()}
        await cur.close()

    queued_urgent = sum(
        int(r["cnt"])
        for r in queue_rows
        if r["state"] in ("queued", "running") and int(r["priority"]) == 0
    )
    queued_bg = sum(
        int(r["cnt"])
        for r in queue_rows
        if r["state"] in ("queued", "running") and int(r["priority"]) == 1
    )

    return {
        "db_path": str(settings.db_path),
        "queue": {
            "urgent_active": queued_urgent,
            "background_active": queued_bg,
            "breakdown": queue_rows,
        },
        "sources": source_views,
        "items": {
            "counts_by_status": item_status_counts,
            "filtered_count": item_status_counts.get("filtered", 0),
            "recent": recent_items,
        },
        "cache": {
            "used_bytes": cache_bytes,
            "max_bytes": settings.media_cache_max_bytes,
            "asset_count": asset_count,
        },
        "mcp_events": {
            "active_subscriptions": active_subs_count,
            "outbox_counts": outbox_counts,
        },
    }


@app.command()
def status(
    json_output: Annotated[
        bool,
        typer.Option("--json", help="以 JSON 格式输出运行状态。"),
    ] = False,
    limit: Annotated[
        int,
        typer.Option("--limit", min=1, max=100, help="展示最近条目的数量。"),
    ] = 10,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="数据目录（默认读取 LET_DOT_WATCH_DATA_DIR 或平台标准用户数据目录）。"),
    ] = None,
) -> None:
    """查看队列深度、四平台收藏夹水位、最近条目 T1/T2/T3 耗时、初筛数量与缓存占用。"""
    settings = _load_settings(data_dir)
    if not settings.db_path.is_file():
        typer.secho(
            f"✗ 数据库尚未初始化：{settings.db_path}（请先运行 `let-dot-watch setup`）",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    snapshot = asyncio.run(_collect_status(settings, limit=limit))
    if json_output:
        typer.echo(json.dumps(snapshot, ensure_ascii=False, indent=2))
        return

    q = snapshot["queue"]
    cache = snapshot["cache"]
    used_mb = cache["used_bytes"] / (1024 * 1024)
    max_mb = cache["max_bytes"] / (1024 * 1024)
    filtered_count = snapshot["items"]["filtered_count"]
    ev = snapshot["mcp_events"]

    typer.echo(f"let-dot-watch 状态概览（{snapshot['db_path']}）")
    typer.echo(
        f"  作业队列 : 急单(p0)活跃 {q['urgent_active']} | 后台(p1)活跃 {q['background_active']}"
    )
    typer.echo(
        f"  本地初筛 : 被拦截 {filtered_count} 条"
        + ("（可用 `let-dot-watch release <item_id>` 手动放行）" if filtered_count else "")
    )
    typer.echo(
        f"  媒体缓存 : {used_mb:.1f} MB / {max_mb:.0f} MB（{cache['asset_count']} 个缓存文件，文字稿永久保留）"
    )
    typer.echo(
        f"  MCP 事件 : 活跃订阅 {ev['active_subscriptions']} | Outbox {ev['outbox_counts'] or '{}'}"
    )

    typer.echo("\n四平台专用收藏夹水位：")
    by_platform = {s["platform"]: s for s in snapshot["sources"]}
    for plat in SUPPORTED_PLATFORMS:
        src = by_platform.get(plat)
        if src is None:
            typer.echo(f"  - {plat:<9} 未绑定专用收藏夹（分享直达可用）")
        else:
            baseline = "已完成" if src["baseline_at"] is not None else "待基线首扫"
            typer.echo(
                f"  - {plat:<9} col={src['collection_id']} auth={src['auth_state']} "
                f"baseline={baseline} seen={src['seen_count']} "
                f"last_scan={_format_ts(src['last_scan_at'])} fails={src['consecutive_fails']}"
            )

    typer.echo(f"\n最近条目（最多 {limit} 条）：")
    recent = snapshot["items"]["recent"]
    if not recent:
        typer.echo("  （暂无内容，试试 `let-dot-watch ingest <链接>`）")
        return
    for item in recent:
        timing_str = _format_timing(item.get("timing_json"))
        title = (item.get("title") or item["content_id"])[:42]
        extra = f" reason={item['filter_reason']}" if item.get("filter_reason") else ""
        typer.echo(
            f"  #{item['id']:<4} [{item['platform']:<8}] {item['status']:<10} p{item['priority']} "
            f"{timing_str:<26} {title}{extra}"
        )


async def _release_item(settings: Settings, item_id: int) -> tuple[dict[str, Any] | None, bool]:
    db = Database(settings.db_path)
    await db.init()
    try:
        existing = await db.get_item(item_id)
        if existing is None:
            return None, False
        if existing["status"] == "ready":
            return existing, True
        updated = await db.release_filtered_item(item_id, priority=0)
        return updated, False
    finally:
        await db.close()


@app.command()
def release(
    item_id: Annotated[
        int,
        typer.Argument(min=1, help="要手动放行的条目 ID。"),
    ],
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="数据目录（默认读取 LET_DOT_WATCH_DATA_DIR 或平台标准用户数据目录）。"),
    ] = None,
) -> None:
    """手动放行被本地初筛拦截的条目（以 priority=0 跳过初筛进入完整处理）。"""
    settings = _load_settings(data_dir)
    if not settings.db_path.is_file():
        typer.secho(
            f"✗ 数据库尚未初始化：{settings.db_path}（请先运行 `let-dot-watch setup`）",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    updated, already_ready = asyncio.run(_release_item(settings, item_id))
    if updated is None:
        typer.secho(f"✗ 未找到条目 item_id={item_id}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    if already_ready:
        typer.secho(f"✓ 条目 #{item_id} 已是 ready 状态，无需放行。", fg=typer.colors.GREEN)
        return
    typer.secho(
        f"✓ 已手动放行条目 #{item_id}（platform={updated['platform']}, status={updated['status']}, "
        "priority=0，跳过本地初筛并已重新入队）",
        fg=typer.colors.GREEN,
    )


_COLLECTION_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]{4,128}$")
_BILI_ML_PATH_RE: Final[re.Pattern[str]] = re.compile(r"/(?:medialist/detail|list)/ml(\d+)")
_BILI_RAW_ML_RE: Final[re.Pattern[str]] = re.compile(r"^(?:ml)?(\d{1,20})$", re.IGNORECASE)
_XHS_COLLECTION_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"/(?:board|collection|favorites)/([A-Za-z0-9_-]{4,128})"
)
_DOUYIN_COLLECTION_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"/(?:collection|collects|favorite|mix/detail)/([A-Za-z0-9_-]{4,128})"
)
_BLOCKED_YOUTUBE_PLAYLISTS: Final[frozenset[str]] = frozenset({"wl", "ll"})


def extract_collection_id(platform: Platform, raw_value: str) -> str:
    """Extract and validate a clean dedicated collection/playlist ID from a URL or raw ID."""
    text = raw_value.strip()
    if not text:
        raise InvalidSourceURLError("收藏夹链接或 ID 不能为空", platform=platform)
    if text.startswith("#") or is_numeric_hashtag(text):
        raise InvalidSourceURLError(
            f"标签 {text!r} 不是有效的收藏夹 ID",
            platform=platform,
        )

    is_url = text.startswith(("http://", "https://"))
    if platform == "youtube":
        if is_url:
            parts = urlsplit(text)
            host = (parts.hostname or "").lower()
            if not (
                host == "youtube.com"
                or host.endswith(".youtube.com")
                or host in {"youtu.be", "www.youtu.be"}
            ):
                raise InvalidSourceURLError(
                    f"不是有效的 YouTube 链接：{raw_value!r}",
                    platform="youtube",
                )
            if "/watch_later" in parts.path.lower():
                raise UnsupportedCollectionError(
                    "YouTube 官方「稍后观看」(Watch Later / WL) 已被 API 限制，禁止绑定。"
                    "请在 YouTube 新建一个专用自定义播放列表（如「待讨论」），再复制其播放列表链接或 ID。",
                    platform="youtube",
                )
            list_vals = parse_qs(parts.query).get("list", [])
            candidate = list_vals[0].strip() if list_vals else ""
            if not candidate:
                raise InvalidSourceURLError(
                    "该 YouTube 链接中未包含 `list=` 播放列表参数，请粘贴专用播放列表链接或播放列表 ID。",
                    platform="youtube",
                )
        else:
            candidate = text

        if candidate.lower() in _BLOCKED_YOUTUBE_PLAYLISTS:
            raise UnsupportedCollectionError(
                f"YouTube 官方系统列表 `{candidate.upper()}`（稍后观看 WL / 赞过的视频 LL）不支持稳定轮询。"
                "请在 YouTube 新建一个专用自定义播放列表（例如「待讨论」），并绑定该自定义播放列表 ID。",
                platform="youtube",
            )
        return validate_youtube_playlist_id(candidate)

    if platform == "bilibili":
        if is_url:
            parts = urlsplit(text)
            host = (parts.hostname or "").lower()
            if not (host == "bilibili.com" or host.endswith(".bilibili.com")):
                raise InvalidSourceURLError(
                    f"不是有效的 B 站收藏夹链接：{raw_value!r}",
                    platform="bilibili",
                )
            query = parse_qs(parts.query)
            fid_vals = query.get("fid", [])
            if fid_vals:
                fid = fid_vals[0].strip()
                if fid.isascii() and fid.isdigit() and int(fid) > 0:
                    return fid
            ml_match = _BILI_ML_PATH_RE.search(parts.path)
            if ml_match and int(ml_match.group(1)) > 0:
                return ml_match.group(1)
            raise InvalidSourceURLError(
                "未能从 B 站链接提取数字收藏夹 ID（需要包含 `fid=...` 或 `/medialist/detail/ml...`）。",
                platform="bilibili",
            )
        raw_match = _BILI_RAW_ML_RE.fullmatch(text)
        if raw_match and int(raw_match.group(1)) > 0:
            return raw_match.group(1)
        raise InvalidSourceURLError(
            f"无效的 B 站收藏夹 ID：{raw_value!r}（请提供纯数字 fid、ml<数字> 或收藏夹网页链接）",
            platform="bilibili",
        )

    if platform == "xhs":
        if is_url:
            parts = urlsplit(text)
            host = (parts.hostname or "").lower()
            if not (host == "xiaohongshu.com" or host.endswith(".xiaohongshu.com")):
                raise InvalidSourceURLError(
                    f"不是有效的小红书收藏专辑链接：{raw_value!r}",
                    platform="xhs",
                )
            query = parse_qs(parts.query)
            for key in ("board_id", "collection_id", "fav_id"):
                vals = query.get(key, [])
                if vals and _COLLECTION_ID_RE.fullmatch(vals[0].strip()):
                    return vals[0].strip()
            path_match = _XHS_COLLECTION_PATH_RE.search(parts.path)
            if path_match:
                return path_match.group(1)
            raise InvalidSourceURLError(
                "未能从小红书链接提取收藏专辑 ID（支持 `/board/<id>`、`board_id=...` 或直接传入原始 ID）。",
                platform="xhs",
            )
        if _COLLECTION_ID_RE.fullmatch(text):
            return text
        raise InvalidSourceURLError(
            f"无效的小红书收藏专辑 ID：{raw_value!r}",
            platform="xhs",
        )

    # douyin
    if is_url:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
        if not (
            host == "douyin.com"
            or host.endswith(".douyin.com")
            or host == "iesdouyin.com"
            or host.endswith(".iesdouyin.com")
        ):
            raise InvalidSourceURLError(
                f"不是有效的抖音收藏夹链接：{raw_value!r}",
                platform="douyin",
            )
        query = parse_qs(parts.query)
        for key in ("collects_id", "collection_id", "favorite_id", "folder_id", "mix_id"):
            vals = query.get(key, [])
            if vals and _COLLECTION_ID_RE.fullmatch(vals[0].strip()):
                return vals[0].strip()
        path_match = _DOUYIN_COLLECTION_PATH_RE.search(parts.path)
        if path_match:
            return path_match.group(1)
        raise InvalidSourceURLError(
            "未能从抖音链接提取收藏夹 ID（支持 `collects_id=...`、`/collection/<id>` 或直接传入原始 ID）。",
            platform="douyin",
        )
    if _COLLECTION_ID_RE.fullmatch(text):
        return text
    raise InvalidSourceURLError(
        f"无效的抖音收藏夹 ID：{raw_value!r}",
        platform="douyin",
    )


async def _bind_source(
    settings: Settings,
    *,
    platform: Platform,
    collection_id: str,
    label: str | None,
    enabled: bool,
) -> tuple[dict[str, Any], bool, str | None]:
    settings.ensure_dirs()
    db = Database(settings.db_path)
    await db.init()
    try:
        existing = await db.get_source(platform)
        prev_col = str(existing["collection_id"]) if existing is not None else None
        changed = prev_col is not None and prev_col != collection_id
        resolved_label = (
            label
            if label is not None
            else (str(existing["label"]) if existing is not None and not changed else "")
        )
        source = await db.upsert_source(
            platform=platform,
            collection_id=collection_id,
            label=resolved_label,
            enabled=enabled,
        )
        return source, changed, prev_col
    finally:
        await db.close()


async def _disable_source(settings: Settings, *, platform: Platform) -> dict[str, Any] | None:
    db = Database(settings.db_path)
    await db.init()
    try:
        existing = await db.get_source(platform)
        if existing is None:
            return None
        return await db.update_source_scan_state(int(existing["id"]), enabled=False)
    finally:
        await db.close()


@app.command()
def bind(
    platform: Annotated[
        str,
        typer.Argument(help="要绑定专用收藏夹的平台：youtube | bilibili | xhs | douyin"),
    ],
    collection_url_or_id: Annotated[
        str,
        typer.Argument(help="专用收藏夹/播放列表的完整网页链接或原始 ID（YouTube 禁止 WL/LL）。"),
    ],
    label: Annotated[
        str | None,
        typer.Option("--label", help="便于识别的备注名（例如「待讨论」）。"),
    ] = None,
    disable: Annotated[
        bool,
        typer.Option("--disable", help="保存绑定配置但暂停自动巡检。"),
    ] = False,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="数据目录（默认读取 LET_DOT_WATCH_DATA_DIR 或平台标准用户数据目录）。"),
    ] = None,
) -> None:
    """为指定平台绑定唯一专用收藏夹/播放列表（首次或换夹自动启用静默基线，绝不历史刷屏）。"""
    normalized = platform.strip().lower()
    if normalized not in SUPPORTED_PLATFORMS:
        typer.secho(
            f"✗ 不支持的平台：{platform!r}（仅支持 {', '.join(SUPPORTED_PLATFORMS)}）",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)

    typed_platform = cast(Platform, normalized)
    try:
        collection_id = extract_collection_id(typed_platform, collection_url_or_id)
    except (InvalidSourceURLError, UnsupportedCollectionError) as exc:
        typer.secho(f"✗ 绑定失败：{exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    settings = _load_settings(data_dir)
    source, changed, prev_col = asyncio.run(
        _bind_source(
            settings,
            platform=typed_platform,
            collection_id=collection_id,
            label=label,
            enabled=not disable,
        )
    )

    state_str = "已启用自动巡检" if source["enabled"] else "已暂停巡检（--disable）"
    label_part = f" label={source['label']!r}" if source["label"] else ""
    typer.secho(
        f"✓ 已绑定 {typed_platform} 专用收藏夹：{source['collection_id']}{label_part}（{state_str}）",
        fg=typer.colors.GREEN,
    )
    if source["baseline_at"] is None:
        if changed:
            typer.echo(
                f"  已从旧收藏夹 `{prev_col}` 切换并重置基线水位：下次巡检将先执行【首次静默基线扫描】"
                "（仅记录已有作品、0 推送、绝不刷屏，不变量 I1）。"
            )
        else:
            typer.echo(
                "  下次巡检将先执行【首次静默基线扫描】（仅记录已有作品、0 推送、绝不刷屏，不变量 I1）；"
                "此后新收藏的内容会自动增量发现并处理。"
            )
    else:
        typer.echo(
            f"  收藏夹 ID 未变更，已保留原有基线水位（baseline_at={_format_ts(source['baseline_at'])}），"
            "将继续增量巡检。"
        )


@app.command()
def unbind(
    platform: Annotated[
        str,
        typer.Argument(help="要停用专用收藏夹巡检的平台：youtube | bilibili | xhs | douyin"),
    ],
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="数据目录（默认读取 LET_DOT_WATCH_DATA_DIR 或平台标准用户数据目录）。"),
    ] = None,
) -> None:
    """停用指定平台的专用收藏夹后台巡检（保留历史文字稿，不影响随时分享直达）。"""
    normalized = platform.strip().lower()
    if normalized not in SUPPORTED_PLATFORMS:
        typer.secho(
            f"✗ 不支持的平台：{platform!r}（仅支持 {', '.join(SUPPORTED_PLATFORMS)}）",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)

    settings = _load_settings(data_dir)
    if not settings.db_path.is_file():
        typer.secho(
            f"✗ 数据库尚未初始化：{settings.db_path}（请先运行 `let-dot-watch setup`）",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    updated = asyncio.run(_disable_source(settings, platform=cast(Platform, normalized)))
    if updated is None:
        typer.secho(f"! {normalized} 当前尚未绑定专用收藏夹，无需解绑。", fg=typer.colors.YELLOW)
        return
    typer.secho(
        f"✓ 已停用 {normalized} 专用收藏夹 `{updated['collection_id']}` 的后台巡检"
        "（历史记录已保留，随时分享直达仍可用）。",
        fg=typer.colors.GREEN,
    )


@app.command("download-model")
def download_model(
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="数据目录（默认读取 LET_DOT_WATCH_DATA_DIR 或平台标准用户数据目录）。"),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force", help="即使权重已存在也重新下载并覆盖。"),
    ] = False,
    url: Annotated[
        str | None,
        typer.Option("--url", help="自定义 HTTPS 镜像压缩包地址（默认读取 LET_DOT_WATCH_ASR_MODEL_URL 或官方 GitHub Release）。"),
    ] = None,
    sha256: Annotated[
        str | None,
        typer.Option("--sha256", help="可选：校验下载压缩包的 64 位 SHA-256 摘要。"),
    ] = None,
) -> None:
    """下载官方开源免费的 SenseVoiceSmall INT8 离线语音转写权重至 <data_dir>/models/sensevoice/。"""
    settings = _load_settings(data_dir)
    model_dir = settings.effective_asr_model_dir
    target_url = resolve_model_url(url)

    typer.echo(f"目标目录：{model_dir}")
    typer.echo(f"下载地址：{target_url}")

    try:
        result = download_sensevoice_model(
            model_dir,
            url=url,
            force=force,
            expected_sha256=sha256,
            num_threads=settings.asr_num_threads,
        )
    except ModelDownloadError as exc:
        typer.secho(f"✗ 模型下载或安全解压失败：{exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    if result.already_present:
        typer.secho(
            f"✓ SenseVoiceSmall INT8 权重已存在于 {result.model_dir}（如需重下请加 --force）",
            fg=typer.colors.GREEN,
        )
    else:
        size_mb = result.archive_bytes / (1024 * 1024)
        typer.secho(
            f"✓ 已安全下载并解压 SenseVoiceSmall INT8 权重（{size_mb:.2f} MB，SHA-256={result.archive_sha256}）",
            fg=typer.colors.GREEN,
        )
    for name, path in result.files.items():
        typer.echo(f"  - {name}: {path} ({path.stat().st_size} bytes)")

    if result.asr_ready:
        typer.secho(f"✓ 离线 ASR 引擎已完全就绪：{result.asr_detail}", fg=typer.colors.GREEN)
    else:
        typer.secho(
            f"! 权重文件已就位，但运行时检查提示：{result.asr_detail}",
            fg=typer.colors.YELLOW,
        )
        typer.echo("  如未安装 `sherpa-onnx`，请执行 `uv sync --extra asr` 或 Docker 镜像默认已内置。")


# --------------------------------------------------------------------------------------
# Cross-platform bootstrap / up / down / service
# --------------------------------------------------------------------------------------
_DataDirOpt = Annotated[
    Path | None,
    typer.Option("--data-dir", help="数据目录（默认读取 LET_DOT_WATCH_DATA_DIR 或平台标准用户数据目录）。"),
]
_HostOpt = Annotated[
    str | None,
    typer.Option("--host", help="监听地址（默认读取 LET_DOT_WATCH_HOST，否则 127.0.0.1）。"),
]
_PortOpt = Annotated[
    int | None,
    typer.Option("--port", min=1, max=65535, help="监听端口（默认读取 LET_DOT_WATCH_PORT，否则 8000）。"),
]
_DotOpt = Annotated[
    bool,
    typer.Option("--dot", help="同时管理 ChatGPT Dot 隧道（tunnel-client）后台服务。"),
]
_JsonOpt = Annotated[
    bool,
    typer.Option("--json", help="以 JSON 格式输出结构化结果。"),
]

_SERVICE_READY_TIMEOUT_SEC: Final = 15.0


class _CurrentStderr:
    """File-like proxy that always writes to the *current* ``sys.stderr``."""

    def write(self, data: str) -> int:
        return sys.stderr.write(data)

    def flush(self) -> None:
        sys.stderr.flush()


def _route_logs_to_stderr(level: str = "WARNING") -> None:
    """Send structured logs to stderr so `--json` keeps stdout a single pure JSON document."""
    configure_logging(level)
    structlog.configure(
        logger_factory=structlog.PrintLoggerFactory(file=cast(TextIO, _CurrentStderr()))
    )


def _print_bootstrap_human(report: BootstrapReport) -> None:
    color = {
        "ready": typer.colors.GREEN,
        "needs_user_action": typer.colors.YELLOW,
        "failed": typer.colors.RED,
    }[report.status]
    typer.secho(
        f"let-dot-watch bootstrap：{report.status}（exit {report.exit_code}）", fg=color
    )
    typer.echo(f"  平台     : {report.platform}/{report.arch}")
    typer.echo(f"  数据目录 : {report.data_dir}")
    typer.echo(f"  服务地址 : {report.server_url}")
    typer.echo(f"  本机就绪 : {'是' if report.local_ready else '否'}   完整连通 : {'是' if report.fully_connected else '否'}")
    for step in report.steps:
        badge = {"ok": "OK  ", "skipped": "SKIP", "warn": "WARN", "fail": "FAIL"}[step.status]
        typer.echo(f"  [{badge}] {step.name:<16} {step.detail}")
    if report.next_actions:
        typer.echo("\n后续步骤")
        for action in report.next_actions:
            label = "需要你操作" if action["actor"] == "user" else "助手可执行"
            if not action["required"]:
                label = "可选"
            typer.echo(f"  【{label}】{action['title']}。{action['command_or_hint']}")


@app.command()
def bootstrap(
    data_dir: _DataDirOpt = None,
    host: _HostOpt = None,
    port: _PortOpt = None,
    dot: Annotated[
        bool,
        typer.Option("--dot/--no-dot", help="接入 ChatGPT Dot：准备 tunnel-client 并检查隧道凭据。"),
    ] = False,
    install_model: Annotated[
        bool,
        typer.Option("--install-model/--no-install-model", help="下载 SenseVoiceSmall INT8 离线语音模型。"),
    ] = True,
    install_browser: Annotated[
        bool,
        typer.Option("--install-browser/--no-install-browser", help="安装 Playwright Chromium（小红书/抖音扫码）。"),
    ] = True,
    install_tunnel: Annotated[
        bool | None,
        typer.Option(
            "--install-tunnel/--no-install-tunnel",
            help="下载并校验官方 tunnel-client（默认仅在 --dot 时安装）。",
        ),
    ] = None,
    install_service: Annotated[
        bool,
        typer.Option("--install-service/--no-install-service", help="注册用户级后台自启服务。"),
    ] = True,
    start: Annotated[
        bool,
        typer.Option("--start/--no-start", help="注册后立即启动后台服务并做在线自检。"),
    ] = True,
    non_interactive: Annotated[
        bool,
        typer.Option("--non-interactive", help="全程不读取标准输入（Agent / 安装脚本模式）。"),
    ] = False,
    json_output: _JsonOpt = False,
) -> None:
    """一键幂等初始化：数据目录与密钥、FFmpeg、模型、浏览器、隧道、后台服务与体检。"""

    def _progress(message: str) -> None:
        typer.echo(message, err=True)

    _route_logs_to_stderr()
    opts = BootstrapOptions(
        data_dir=data_dir,
        host=host,
        port=port,
        dot=dot,
        install_model=install_model,
        install_browser=install_browser,
        install_tunnel=install_tunnel,
        install_service=install_service,
        start=start,
        non_interactive=non_interactive,
        progress=_progress,
    )
    report = run_bootstrap(opts)
    if json_output:
        typer.echo(report.to_json())
    else:
        _print_bootstrap_human(report)
    raise typer.Exit(code=report.exit_code)


def _read_tunnel_id(settings: Settings) -> str:
    env = read_env_file(settings.secrets_dir / TUNNEL_ENV_FILENAME)
    return env.get("CONTROL_PLANE_TUNNEL_ID", "").strip()


def _build_service_spec(settings: Settings, *, dot: bool, require_ready_tunnel: bool) -> ServiceSpec:
    tunnel_bin = find_tunnel_client(settings.data_dir) if dot else None
    if require_ready_tunnel:
        store = SecretStore(settings.secrets_dir)
        try:
            has_key = store.has_openai_key()
        except (OSError, SecretError):
            has_key = False
        with_tunnel = bool(dot and tunnel_bin is not None and has_key and _read_tunnel_id(settings))
    else:
        with_tunnel = dot
    return ServiceSpec(
        data_dir=settings.data_dir,
        let_dot_watch_bin=Path(shutil.which("let-dot-watch") or sys.argv[0]),
        host=settings.host,
        port=settings.port,
        with_tunnel=with_tunnel,
        tunnel_bin=tunnel_bin,
    )


def _service_manager() -> ServiceManager:
    try:
        return get_service_manager()
    except ServiceError as exc:
        typer.secho(f"✗ {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=EXIT_SERVICE_FAIL) from exc


async def _wait_for_instance(
    settings: Settings, *, timeout_sec: float
) -> tuple[str, str]:
    url = _default_server_url(settings)
    deadline = time.monotonic() + max(0.0, timeout_sec)
    state, detail = await probe_local_instance(url, settings.data_dir)
    while state not in ("ours", "foreign") and time.monotonic() < deadline:
        await asyncio.sleep(0.5)
        state, detail = await probe_local_instance(url, settings.data_dir)
    return state, detail


def _dot_tunnel_warnings(settings: Settings, spec: ServiceSpec, *, dot: bool) -> None:
    if not dot or spec.with_tunnel:
        return
    if spec.tunnel_bin is None:
        typer.secho(
            "! 未找到 tunnel-client：运行 `let-dot-watch bootstrap --dot`（macOS 也可 "
            "`brew install openai/tools/tunnel-client`）后重试。",
            fg=typer.colors.YELLOW,
            err=True,
        )
    else:
        typer.secho(
            "! 尚未配置 Dot 隧道凭据：请在本机终端亲自运行 `let-dot-watch setup --dot`（切勿把密钥粘贴到 AI 对话中）。",
            fg=typer.colors.YELLOW,
            err=True,
        )


@app.command()
def up(
    data_dir: _DataDirOpt = None,
    host: _HostOpt = None,
    port: _PortOpt = None,
    dot: _DotOpt = False,
    foreground: Annotated[
        bool,
        typer.Option("--foreground", help="在当前终端前台运行服务（不注册后台服务）。"),
    ] = False,
) -> None:
    """启动 let-dot-watch（默认注册并接管用户级后台服务；--foreground 前台运行）。"""
    settings = _load_settings(data_dir, host=host, port=port)
    if foreground or in_container():
        if dot:
            typer.secho(
                "! 前台模式只运行 let-dot-watch 服务；tunnel-client 请用 `let-dot-watch service start --dot` "
                "或 Docker Compose `--profile dot` 托管。",
                fg=typer.colors.YELLOW,
                err=True,
            )
        _run_server(settings)
        return

    asyncio.run(_init_storage(settings))
    SecretStore(settings.secrets_dir).ensure_keys()
    spec = _build_service_spec(settings, dot=dot, require_ready_tunnel=True)
    _dot_tunnel_warnings(settings, spec, dot=dot)

    state, detail = asyncio.run(probe_local_instance(_default_server_url(settings), settings.data_dir))
    if state in {"foreign", "unhealthy"}:
        typer.secho(
            f"✗ PORT_CONFLICT：端口 {settings.port} 已被非本实例进程占用（{detail}）。"
            "切勿强杀未知进程，请改用 `--port <PORT>`。",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=EXIT_SECURITY_FAIL)

    manager = _service_manager()
    try:
        manager.install(spec)
        if state == "ours":
            manager.restart(spec)
        else:
            manager.start(spec)
    except ServiceError as exc:
        typer.secho(f"✗ 启动后台服务失败：{exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=EXIT_SERVICE_FAIL) from exc

    ready_state, ready_detail = asyncio.run(
        _wait_for_instance(settings, timeout_sec=_SERVICE_READY_TIMEOUT_SEC)
    )
    if ready_state == "foreign":
        typer.secho(f"✗ PORT_CONFLICT：{ready_detail}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=EXIT_SECURITY_FAIL)
    if ready_state != "ours":
        typer.secho(
            f"✗ 后台服务未在 {_SERVICE_READY_TIMEOUT_SEC:.0f}s 内就绪（{ready_detail}）；"
            f"请查看 `{settings.logs_dir}` 或运行 `let-dot-watch up --foreground` 排查。",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=EXIT_SERVICE_FAIL)
    backend = getattr(manager, "backend_name", type(manager).__name__)
    tunnel_note = "（含 tunnel-client）" if spec.with_tunnel else ""
    typer.secho(
        f"✓ let-dot-watch 已通过 {backend} 后台运行{tunnel_note}：{_default_server_url(settings)}",
        fg=typer.colors.GREEN,
    )


@app.command()
def down(data_dir: _DataDirOpt = None) -> None:
    """停止 let-dot-watch 后台服务（含已安装的 tunnel-client）。"""
    settings = _load_settings(data_dir)
    manager = _service_manager()
    spec = _build_service_spec(settings, dot=False, require_ready_tunnel=False)
    try:
        current = manager.status(spec)
        if current.tunnel_installed:
            spec = _build_service_spec(settings, dot=True, require_ready_tunnel=False)
        manager.stop(spec)
    except ServiceError as exc:
        typer.secho(f"✗ 停止后台服务失败：{exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=EXIT_SERVICE_FAIL) from exc
    typer.secho("✓ 已停止 let-dot-watch 后台服务。", fg=typer.colors.GREEN)


def _run_service_action(
    action: str,
    *,
    data_dir: Path | None,
    host: str | None,
    port: int | None,
    dot: bool,
    json_output: bool,
) -> None:
    settings = _load_settings(data_dir, host=host, port=port)
    manager = _service_manager()
    require_ready = action in {"install", "start", "restart"}
    if action == "install":
        settings.ensure_dirs()
    spec = _build_service_spec(settings, dot=dot, require_ready_tunnel=require_ready)
    paths: list[Path] = []
    try:
        if action == "install":
            paths = manager.install(spec)
        elif action == "start":
            manager.start(spec)
        elif action == "stop":
            manager.stop(spec)
        elif action == "restart":
            manager.restart(spec)
        elif action == "uninstall":
            paths = manager.uninstall(spec)
        current = manager.status(spec)
    except ServiceError as exc:
        if json_output:
            typer.echo(
                json.dumps(
                    {"action": action, "ok": False, "error": str(exc)},
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            typer.secho(f"✗ service {action} 失败：{exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=EXIT_SERVICE_FAIL) from exc

    payload = {
        "action": action,
        "ok": True,
        "data_dir": str(settings.data_dir),
        "server_url": _default_server_url(settings),
        "with_tunnel": spec.with_tunnel,
        "paths": [str(p) for p in paths],
        "status": current.to_dict(),
    }
    if json_output:
        typer.echo(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    if action != "status":
        typer.secho(f"✓ service {action} 完成（{current.backend}）", fg=typer.colors.GREEN)
        if not json_output:
            _dot_tunnel_warnings(settings, spec, dot=dot and require_ready)
    typer.echo(
        f"  backend={current.backend} installed={current.installed} running={current.running} "
        f"tunnel_installed={current.tunnel_installed} tunnel_running={current.tunnel_running}"
    )
    if current.detail:
        typer.echo(f"  {current.detail}")
    for p in paths:
        typer.echo(f"  - {p}")


@service_app.command("install")
def service_install(
    data_dir: _DataDirOpt = None,
    host: _HostOpt = None,
    port: _PortOpt = None,
    dot: _DotOpt = False,
    json_output: _JsonOpt = False,
) -> None:
    """注册用户级后台服务（不立即启动）。"""
    _run_service_action("install", data_dir=data_dir, host=host, port=port, dot=dot, json_output=json_output)


@service_app.command("start")
def service_start(
    data_dir: _DataDirOpt = None,
    host: _HostOpt = None,
    port: _PortOpt = None,
    dot: _DotOpt = False,
    json_output: _JsonOpt = False,
) -> None:
    """启动已注册的后台服务。"""
    _run_service_action("start", data_dir=data_dir, host=host, port=port, dot=dot, json_output=json_output)


@service_app.command("stop")
def service_stop(
    data_dir: _DataDirOpt = None,
    host: _HostOpt = None,
    port: _PortOpt = None,
    dot: _DotOpt = False,
    json_output: _JsonOpt = False,
) -> None:
    """停止后台服务。"""
    _run_service_action("stop", data_dir=data_dir, host=host, port=port, dot=dot, json_output=json_output)


@service_app.command("restart")
def service_restart(
    data_dir: _DataDirOpt = None,
    host: _HostOpt = None,
    port: _PortOpt = None,
    dot: _DotOpt = False,
    json_output: _JsonOpt = False,
) -> None:
    """重启后台服务。"""
    _run_service_action("restart", data_dir=data_dir, host=host, port=port, dot=dot, json_output=json_output)


@service_app.command("status")
def service_status(
    data_dir: _DataDirOpt = None,
    host: _HostOpt = None,
    port: _PortOpt = None,
    dot: _DotOpt = False,
    json_output: _JsonOpt = False,
) -> None:
    """查看后台服务状态。"""
    _run_service_action("status", data_dir=data_dir, host=host, port=port, dot=dot, json_output=json_output)


@service_app.command("uninstall")
def service_uninstall(
    data_dir: _DataDirOpt = None,
    host: _HostOpt = None,
    port: _PortOpt = None,
    dot: _DotOpt = False,
    json_output: _JsonOpt = False,
) -> None:
    """停止并移除后台服务配置（保留数据目录与密钥）。"""
    _run_service_action("uninstall", data_dir=data_dir, host=host, port=port, dot=dot, json_output=json_output)


__all__ = ["app", "extract_collection_id", "service_app"]
