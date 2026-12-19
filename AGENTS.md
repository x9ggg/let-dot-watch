# AGENTS.md

Repository contract for coding and operations agents working in `let-dot-watch`.

## Installation & Local Deployment

When asked to install, bootstrap, deploy, start, or troubleshoot local setup on macOS, Windows, Linux, or Docker NAS, read and execute [`INSTALL.md`](INSTALL.md) verbatim:
- Check local shell capability first; if unavailable (e.g., cloud-only chat), return the OS-specific 1-line install command from `INSTALL.md` instead of claiming installation succeeded.
- Invoke installers with `--json` (`-Json` in PowerShell) so `stdout` yields machine-readable verification from `let-dot-watch bootstrap --non-interactive --json`.
- Treat exit code `10` (`local_ready: true`, `status: "needs_user_action"`) as local setup complete and present `next_actions` to the user without retrying in a loop.

## Security Red Lines

- Keep all credentials strictly inside `<data_dir>/secrets/` (POSIX `0700`/`0600` or Windows protected NTFS DACL). Never read, print, log, commit, or ask the user to paste `secrets/*` (`master.key`, `mcp.key`, `ingest.key`, `openai.key`, `auth_*.enc`, `tunnel.env`), browser cookies, or temporary login tokens.
- Preserve all cryptographic and filesystem invariants: pinned SHA-256 verification on downloads, anti-zip-slip / anti-tar-slip extraction, anti-TOCTOU fd streaming to FFmpeg, `mcp.key != ingest.key` isolation, and fail-closed `master.key` checks. Never bypass OS security gates (macOS Gatekeeper, Windows SmartScreen, ACL checks).
- Distinguish `local_ready` from `fully_connected`: never claim Dot tunnel connection or platform QR/OAuth login is complete until the user finishes the human-only steps and `let-dot-watch doctor --json --strict` verifies it.

## Development & Verification Commands

Run targeted checks during iteration and the full suite before handing off code changes:

```bash
uv run ruff check src tests
uv run mypy src
uv run pytest -q
```
