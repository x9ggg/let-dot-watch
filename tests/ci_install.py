"""Exercise the actual installer on disposable GitHub-hosted VMs, without account credentials."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BACKENDS = {"linux": "systemd_user", "darwin": "launchd", "windows": "windows_task"}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def verify_doctor(report: dict[str, Any]) -> None:
    checks = {c["id"]: c for c in report["checks"]}
    for key in ("sqlite", "secrets", "asr", "browser", "mcp", "tunnel", "events"):
        require(checks[key]["status"] == "pass", f"doctor: {key} did not pass")
    # FFmpeg builds without fd: use the supported stdin fallback.
    require(checks["ffmpeg"]["status"] in {"pass", "warn"}, "FFmpeg unavailable")
    require(checks["secrets"]["details"]["has_openai_key"] is False, "Unexpected runtime key")
    require(checks["tunnel"]["details"]["dot_enabled"] is False, "Unexpected Dot configuration")
    require(checks["events"]["details"]["active_subscriptions"] == 0, "Unexpected subscription")
    require(report["local_ready"] is True and report["ok"] is True, "Local doctor failed")
    require(report["fully_connected"] is False, "Doctor reported a connected account")


def verify_install(report: dict[str, Any], platform: str, data: Path) -> None:
    require(
        report["exit_code"] == 10 and report["status"] == "needs_user_action", "Wrong exit state"
    )
    require(report["platform"] == platform, "Unexpected installer platform")
    require(Path(report["data_dir"]).samefile(data), "Wrong installation directory")
    require(report["local_ready"] is True, "Local service not ready")
    require(report["fully_connected"] is False, "Installer reported a connected account")
    steps = {s["name"]: s for s in report["steps"]}
    for name in ("storage_and_keys", "asr_model", "browser", "tunnel_client", "service"):
        require(steps[name]["status"] == "ok", f"Missing or incomplete step: {name}")
    for name in ("ffmpeg", "doctor"):
        require(steps[name]["status"] in {"ok", "warn"}, f"Unexpected status for {name}")
    require(steps["asr_model"]["data"]["asr_ready"] is True, "ASR unavailable")
    service = steps["service"]["data"]
    require(service["backend"] == BACKENDS[platform], "Wrong service manager")
    require(service["with_tunnel"] is False, "Tunnel started without credentials")
    actions = [a for a in report["next_actions"] if a["required"] is True]
    require(bool(actions), "No required action")
    first = actions[0]
    require(
        first["code"] == "DOT_CREDENTIALS_REQUIRED" and first["actor"] == "user",
        "First required step must be user credential entry",
    )
    require(
        "let-dot-watch setup --dot" in first["command_or_hint"], "Missing credential instructions"
    )
    verify_doctor(report["doctor"])
    print("Verified fresh storage, FFmpeg, SenseVoice, Chromium, tunnel-client and local service")


def service_diagnostics(step: dict[str, Any]) -> None:
    """Show native startup failures before uninstall, never dump complete service logs."""
    data = Path(os.environ["LET_DOT_WATCH_DATA_DIR"])
    print(f"Service: step elapsed {step['duration_ms']}ms, registered={bool(step.get('data'))}")
    # InteractiveToken is the task XML logon type, not a credential value.
    detail = step["detail"].replace("InteractiveToken", "interactive logon").replace("::", ": ")
    lines = detail.splitlines()
    if sys.platform == "linux":
        for args in (
            [
                "systemctl",
                "--user",
                "show",
                "let-dot-watch.service",
                "-p",
                "LoadState,ActiveState,SubState,Result,ExecMainStatus",
            ],
            [
                "journalctl",
                "--user",
                "-u",
                "let-dot-watch.service",
                "-n",
                "40",
                "-o",
                "cat",
                "--no-pager",
            ],
        ):
            result = subprocess.run(args, capture_output=True, timeout=15)
            lines.extend(result.stdout.decode(errors="replace").splitlines())
    elif step.get("data"):
        if os.name == "nt":
            result = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-Command",
                    r"(Get-ScheduledTaskInfo -TaskPath '\let-dot-watch\' -TaskName Server).LastTaskResult",
                ],
                capture_output=True,
                timeout=15,
            )
            last_result = result.stdout.decode("utf-8-sig", errors="replace").strip()
            if last_result.isdigit():
                print("Scheduled task result:", int(last_result))
            else:
                print("Scheduled task result: unavailable, query exit", result.returncode)
                lines.extend(result.stderr.decode(errors="replace").splitlines())
        log = data / "logs" / ("server.log" if os.name == "nt" else "server.err.log")
        if log.is_file():
            raw = log.read_bytes()
            lines.extend(
                raw.decode(
                    "utf-16" if raw.startswith(b"\xff\xfe") else "utf-8", errors="replace"
                ).splitlines()[-40:]
            )

    for line in dict.fromkeys(lines):
        if not line.strip() or re.search(
            r"secret|cookie|token|password|key|authorization|https://|sk-|::", line, re.I
        ):
            continue
        if line in detail or re.search(
            r"error|exception|failed|denied|not found|status=|state=|result=|失败|未在", line, re.I
        ):
            print("Service:", line[:300])


def run_json(label: str, cmd: list[str], cwd: Path, expected: int = 0) -> dict[str, Any]:
    # Do not publish raw logs, JSON, or the data directory as Actions artifacts.
    print(f"Running {label}")
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=1200 if label == "install" else 90,
    )
    try:
        report = json.loads(proc.stdout.decode("utf-8-sig"))
    except (UnicodeError, ValueError):
        raise RuntimeError(f"{label}: invalid JSON (process exited {proc.returncode})") from None
    require(isinstance(report, dict), f"{label}: expected one JSON object")
    if proc.returncode != expected:
        failed = [s["name"] for s in report.get("steps", []) if s.get("status") == "fail"]
        if "service" in failed:
            service_diagnostics(next(s for s in report["steps"] if s["name"] == "service"))
        doctor = report.get("doctor") or report
        checks = [c["id"] for c in doctor.get("checks", []) if c.get("status") == "fail"]
        raise RuntimeError(
            f"{label}: exit {proc.returncode}, expected {expected}, failed steps: {failed}, "
            f"failed checks: {checks}"
        )
    return report


def installer(work: Path) -> tuple[list[str], Path]:
    # PR merge commits need not be available from the public archive endpoints.
    if os.environ["GITHUB_EVENT_NAME"] == "pull_request":
        if os.name == "nt":
            return ["powershell.exe", "-NoProfile", "-File", "scripts/install.ps1", "-Json"], ROOT
        return ["bash", "scripts/install.sh", "--json"], ROOT

    # Exercise the documented remote entry from outside the checkout. Pin BOTH
    # the launcher and the package archive to the commit being tested.
    repo, sha = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"]
    base = f"https://raw.githubusercontent.com/{repo}/{sha}/scripts"
    archive = f"https://github.com/{repo}/archive/{sha}"
    if os.name == "nt":
        os.environ["LET_DOT_WATCH_ZIP_URL"] = archive + ".zip"
        return [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            f"& ([scriptblock]::Create((Invoke-RestMethod -ErrorAction Stop {base}/install.ps1))) -Json",
        ], work
    os.environ["LET_DOT_WATCH_TARBALL_URL"] = archive + ".tar.gz"
    return [
        "bash",
        "-c",
        'script=$(curl -fsSL "$1") && test -n "$script" && bash -c "$script" -- --json',
        "--",
        f"{base}/install.sh",
    ], work


def main() -> None:
    require(
        os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and os.environ.get("GITHUB_ACTIONS") == "true",
        "Requires a disposable hosted runner",
    )
    platform = {"win32": "windows"}.get(sys.platform, sys.platform)
    work = Path(tempfile.mkdtemp(prefix="ldw-", dir=os.environ["RUNNER_TEMP"]))
    data = work / "data"
    bin_dir = work / "bin"
    cli = str(bin_dir / ("let-dot-watch.exe" if os.name == "nt" else "let-dot-watch"))
    os.environ.update(
        LET_DOT_WATCH_DATA_DIR=str(data),
        UV_TOOL_BIN_DIR=str(bin_dir),
        UV_TOOL_DIR=str(work / "tools"),
        PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
        PYTHONUTF8="1",
    )
    cmd, cwd = installer(work)
    try:
        result = run_json("install", cmd, cwd, expected=10)
        verify_install(result, platform, data)
        print(
            "Installer exit 10: local_ready=true, fully_connected=false, DOT_CREDENTIALS_REQUIRED"
        )
        status = run_json("service status", [cli, "service", "status", "--json"], work)["status"]
        require(status["backend"] == BACKENDS[platform], "Unexpected service backend")
        require(status["installed"] is True and status["running"] is True, "Service not running")
        require(status["tunnel_running"] is False, "Unexpected running tunnel")
        verify_doctor(run_json("live doctor", [cli, "doctor", "--json", "--strict"], work))
        print(f"{BACKENDS[platform]} and live MCP verified. Stopped before account setup.")
    finally:
        if Path(cli).is_file() and data.is_dir():
            removed = run_json("cleanup", [cli, "service", "uninstall", "--json"], work)
            require(removed["status"]["installed"] is False, "Service cleanup failed")


if __name__ == "__main__":
    main()
