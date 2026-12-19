#!/usr/bin/env bash
set -euo pipefail

# Thin zero-friction launcher for let-dot-watch on macOS and Linux.
# CRITICAL: All launcher messages and subprocess stdout MUST go to stderr (>&2)
# so `--json` preserves 100% pure JSON on stdout from `let-dot-watch bootstrap`.

log() {
  printf '[let-dot-watch] %s\n' "$*" >&2
}

die() {
  local code="$1"
  shift
  printf '[let-dot-watch] ERROR: %s\n' "$*" >&2
  exit "$code"
}

is_repo_dir() {
  local dir="$1"
  [[ -f "$dir/pyproject.toml" ]] && grep -Eq '^[[:space:]]*name[[:space:]]*=[[:space:]]*"let-dot-watch"' "$dir/pyproject.toml"
}

prepend_path_if_dir() {
  local dir="$1"
  if [[ -d "$dir" ]]; then
    case ":${PATH}:" in
      *":${dir}:"*) ;;
      *) PATH="${dir}:${PATH}" ;;
    esac
  fi
}

append_path_if_dir() {
  local dir="$1"
  if [[ -d "$dir" ]]; then
    case ":${PATH}:" in
      *":${dir}:"*) ;;
      *) PATH="${PATH}:${dir}" ;;
    esac
  fi
}

fetch_to_stdout() {
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- "$url"
  else
    die 20 "Neither curl nor wget is available; install curl and retry."
  fi
}

# Ensure user-local and Homebrew tool paths are discoverable in minimal non-login shells
# without overriding user-configured PATH entries.
prepend_path_if_dir "$HOME/.cargo/bin"
prepend_path_if_dir "$HOME/.local/bin"
append_path_if_dir "/opt/homebrew/bin"
append_path_if_dir "/usr/local/bin"
export PATH

OS_NAME="$(uname -s)"
REPO_URL="${LET_DOT_WATCH_REPO_URL:-https://github.com/x9ggg/let-dot-watch.git}"
TARBALL_URL="${LET_DOT_WATCH_TARBALL_URL:-https://github.com/x9ggg/let-dot-watch/archive/refs/heads/main.tar.gz}"
DEFAULT_SRC_DIR="${LET_DOT_WATCH_SRC_DIR:-$HOME/.local/share/let-dot-watch-src}"

# Parse flags relevant to pre-bootstrap OS dependency hints (Bash 3.2 safe under set -u).
# Connect to ChatGPT Dot by default; pass `--no-dot` to opt out.
WANT_DOT=1
NO_INSTALL_TUNNEL=0
if [[ $# -gt 0 ]]; then
  for arg in "$@"; do
    case "$arg" in
      --dot) WANT_DOT=1 ;;
      --no-dot) WANT_DOT=0 ;;
      --no-install-tunnel) NO_INSTALL_TUNNEL=1 ;;
      --install-tunnel) NO_INSTALL_TUNNEL=0 ;;
    esac
  done
fi

# 1. Locate local let-dot-watch repository or fetch standalone source.
SRC_DIR=""
if is_repo_dir "$PWD"; then
  SRC_DIR="$PWD"
  log "Using local repository: $SRC_DIR"
elif [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_PARENT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  if is_repo_dir "$SCRIPT_PARENT"; then
    SRC_DIR="$SCRIPT_PARENT"
    log "Using repository from script path: $SRC_DIR"
  fi
fi

if [[ -z "$SRC_DIR" ]]; then
  SRC_DIR="$DEFAULT_SRC_DIR"
  mkdir -p "$(dirname "$SRC_DIR")" >&2
  if command -v git >/dev/null 2>&1; then
    if [[ -d "$SRC_DIR/.git" ]]; then
      log "Updating cached repository in $SRC_DIR..."
      git -C "$SRC_DIR" fetch --depth 1 origin main >&2 \
        || die 20 "Failed to fetch updates from $REPO_URL (check network/proxy)."
      git -C "$SRC_DIR" reset --hard FETCH_HEAD >&2 \
        || die 20 "Failed to update repository in $SRC_DIR."
    else
      log "Cloning $REPO_URL into $SRC_DIR..."
      rm -rf "$SRC_DIR"
      git clone --depth 1 "$REPO_URL" "$SRC_DIR" >&2 \
        || die 20 "Failed to clone $REPO_URL (check network/proxy)."
    fi
  else
    log "git not found; downloading source archive from $TARBALL_URL..."
    TMP_WORK="$(mktemp -d)"
    trap 'rm -rf "$TMP_WORK"' EXIT
    ARCHIVE_FILE="$TMP_WORK/main.tar.gz"
    EXTRACT_DIR="$TMP_WORK/extract"
    mkdir -p "$EXTRACT_DIR"
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL "$TARBALL_URL" -o "$ARCHIVE_FILE" >&2 \
        || die 20 "Failed to download $TARBALL_URL (check network/proxy)."
    elif command -v wget >/dev/null 2>&1; then
      wget -qO "$ARCHIVE_FILE" "$TARBALL_URL" >&2 \
        || die 20 "Failed to download $TARBALL_URL (check network/proxy)."
    else
      die 20 "Neither git, curl, nor wget is installed; cannot download let-dot-watch."
    fi
    tar -xzf "$ARCHIVE_FILE" -C "$EXTRACT_DIR" >&2 \
      || die 20 "Failed to extract $TARBALL_URL."
    EXTRACTED_ROOT=""
    for candidate in "$EXTRACT_DIR"/*; do
      if [[ -d "$candidate" ]] && is_repo_dir "$candidate"; then
        EXTRACTED_ROOT="$candidate"
        break
      fi
    done
    if [[ -z "$EXTRACTED_ROOT" ]]; then
      die 20 "Downloaded archive did not contain a valid let-dot-watch pyproject.toml."
    fi
    rm -rf "$SRC_DIR"
    mv "$EXTRACTED_ROOT" "$SRC_DIR"
    rm -rf "$TMP_WORK"
    trap - EXIT
  fi
fi

# 2. Ensure uv is installed.
if ! command -v uv >/dev/null 2>&1; then
  log "uv not found; installing uv from https://astral.sh/uv/install.sh..."
  fetch_to_stdout "https://astral.sh/uv/install.sh" | sh >&2 \
    || die 20 "Failed to install uv (check network or HTTP_PROXY/HTTPS_PROXY)."
  prepend_path_if_dir "$HOME/.cargo/bin"
  prepend_path_if_dir "$HOME/.local/bin"
  export PATH
  command -v uv >/dev/null 2>&1 || die 20 "uv installed but not found in PATH ($HOME/.local/bin)."
fi

# 3. OS-specific system dependency checks (never hang on sudo or bypass Gatekeeper).
if [[ "$OS_NAME" == "Darwin" ]]; then
  if ! command -v ffmpeg >/dev/null 2>&1; then
    if command -v brew >/dev/null 2>&1; then
      log "ffmpeg not found; installing via Homebrew..."
      HOMEBREW_NO_AUTO_UPDATE=1 brew install ffmpeg >&2 \
        || log "Warning: brew install ffmpeg failed; bootstrap will report exact status."
    else
      log "Hint: ffmpeg is missing and Homebrew is not installed. Install Homebrew (https://brew.sh) then run: brew install ffmpeg"
    fi
  fi

  if [[ "$WANT_DOT" -eq 1 && "$NO_INSTALL_TUNNEL" -eq 0 ]] && ! command -v tunnel-client >/dev/null 2>&1; then
    if command -v brew >/dev/null 2>&1; then
      log "Installing official signed tunnel-client via Homebrew (openai/tools/tunnel-client)..."
      HOMEBREW_NO_AUTO_UPDATE=1 brew install openai/tools/tunnel-client >&2 \
        || log "Warning: brew install openai/tools/tunnel-client failed; bootstrap will fall back to SHA-256 verified release download (without bypassing Gatekeeper)."
    else
      log "Hint: For official Homebrew-signed tunnel-client on macOS, run: brew install openai/tools/tunnel-client"
    fi
  fi
elif [[ "$OS_NAME" == "Linux" ]]; then
  if ! command -v ffmpeg >/dev/null 2>&1; then
    log "Hint: ffmpeg not found. Install system dependencies manually (no sudo prompt here):"
    log "  sudo apt-get update && sudo apt-get install -y ffmpeg xvfb"
  fi
fi

# 4. Install or upgrade let-dot-watch via uv tool (respecting optional extras and proxy/index env vars).
EXTRAS=()
if [[ "${LET_DOT_WATCH_INSTALL_ASR:-1}" != "0" ]]; then
  EXTRAS+=("asr")
fi
if [[ "${LET_DOT_WATCH_INSTALL_LOGIN:-1}" != "0" ]]; then
  EXTRAS+=("login")
fi

SPEC="$SRC_DIR"
if [[ ${#EXTRAS[@]} -gt 0 ]]; then
  EXTRAS_CSV="$(IFS=,; echo "${EXTRAS[*]}")"
  SPEC="${SRC_DIR}[${EXTRAS_CSV}]"
fi

log "Installing let-dot-watch via uv tool install (${SPEC})..."
uv tool install --force --python 3.12 "$SPEC" >&2 \
  || die 20 "uv tool install failed (if in mainland China, set UV_DEFAULT_INDEX or HTTP_PROXY/HTTPS_PROXY)."

# 5. Locate installed CLI binary and hand off cleanly to bootstrap.
# Prefer the executable `uv tool install` just produced over any stale copy on PATH.
LET_DOT_WATCH_BIN=""
UV_BIN_DIR="$(uv tool dir --bin 2>/dev/null || true)"
if [[ -n "$UV_BIN_DIR" && -x "$UV_BIN_DIR/let-dot-watch" ]]; then
  LET_DOT_WATCH_BIN="$UV_BIN_DIR/let-dot-watch"
elif command -v let-dot-watch >/dev/null 2>&1; then
  LET_DOT_WATCH_BIN="$(command -v let-dot-watch)"
elif [[ -x "$HOME/.local/bin/let-dot-watch" ]]; then
  LET_DOT_WATCH_BIN="$HOME/.local/bin/let-dot-watch"
fi

if [[ -z "$LET_DOT_WATCH_BIN" ]]; then
  die 20 "let-dot-watch executable not found after uv tool install."
fi

# Default to `--dot` and lightweight env switches first so explicit user flags
# (e.g. `--no-dot`, `--install-model`) still win (Click/Typer last-flag-wins).
BOOTSTRAP_ARGS=(bootstrap --non-interactive --dot)
if [[ "${LET_DOT_WATCH_INSTALL_ASR:-1}" == "0" ]]; then
  BOOTSTRAP_ARGS+=(--no-install-model)
fi
if [[ "${LET_DOT_WATCH_INSTALL_LOGIN:-1}" == "0" ]]; then
  BOOTSTRAP_ARGS+=(--no-install-browser)
fi

log "Handing off to: $LET_DOT_WATCH_BIN ${BOOTSTRAP_ARGS[*]} $*"
exec "$LET_DOT_WATCH_BIN" "${BOOTSTRAP_ARGS[@]}" ${1+"$@"}
