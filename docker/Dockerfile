# syntax=docker/dockerfile:1.7
# let-dot-watch — single main image: Python 3.12 + FFmpeg (+ optional offline ASR / on-demand login).
#
#   docker build -f docker/Dockerfile -t let-dot-watch .                       # core (subtitles/notes/articles)
#   docker build -f docker/Dockerfile --build-arg INSTALL_ASR=1 -t let-dot-watch .    # + sherpa-onnx SenseVoiceSmall
#   docker build -f docker/Dockerfile --build-arg INSTALL_LOGIN=1 -t let-dot-watch .  # + Xvfb/Playwright Chromium (xhs/douyin QR login)
#
# Build context is the repository root (compose.yml sets `context: ..`).

ARG PYTHON_VERSION=3.12

# ---------------------------------------------------------------- builder ----
FROM python:${PYTHON_VERSION}-slim AS builder
ARG INSTALL_ASR=0
ARG INSTALL_LOGIN=0
ARG UV_DEFAULT_INDEX=""
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src
COPY pyproject.toml uv.lock* ./
RUN --mount=type=cache,target=/root/.cache/uv \
    set -eu; \
    extras=""; \
    if [ "$INSTALL_ASR" = "1" ]; then extras="$extras --extra asr"; fi; \
    if [ "$INSTALL_LOGIN" = "1" ]; then extras="$extras --extra login"; fi; \
    if [ -n "$UV_DEFAULT_INDEX" ]; then export UV_DEFAULT_INDEX; fi; \
    if [ -f uv.lock ]; then \
        uv sync --frozen --no-dev --no-install-project $extras; \
    else \
        uv venv /opt/venv; \
    fi

FROM builder AS app-builder
COPY README.md ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    set -eu; \
    extras=""; \
    if [ "$INSTALL_ASR" = "1" ]; then extras="$extras --extra asr"; fi; \
    if [ "$INSTALL_LOGIN" = "1" ]; then extras="$extras --extra login"; fi; \
    if [ -n "$UV_DEFAULT_INDEX" ]; then export UV_DEFAULT_INDEX; fi; \
    if [ -f uv.lock ]; then \
        uv sync --frozen --no-dev --no-editable $extras; \
    else \
        spec="."; \
        if [ -n "$extras" ]; then spec=".[$(echo $extras | sed 's/--extra //g; s/ /,/g')]"; fi; \
        uv pip install --python /opt/venv/bin/python "$spec"; \
    fi

# ---------------------------------------------------------------- runtime ----
FROM python:${PYTHON_VERSION}-slim AS runtime
ARG INSTALL_LOGIN=0
ARG LET_DOT_WATCH_UID=1000
ARG LET_DOT_WATCH_GID=1000
ARG PLAYWRIGHT_DOWNLOAD_HOST=""

ENV PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LET_DOT_WATCH_DATA_DIR=/data \
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ffmpeg ca-certificates tini; \
    if [ "$INSTALL_LOGIN" = "1" ]; then \
        apt-get install -y --no-install-recommends xvfb xauth fonts-noto-cjk; \
    fi; \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv

# Chromium is only installed (not running) — browser processes start on demand during
# QR login and are killed right after; device profiles persist under /data/profiles/.
# Keeping Chromium installation before copying app-builder ensures src/ edits reuse this layer.
RUN set -eu; \
    if [ "$INSTALL_LOGIN" = "1" ]; then \
        if [ -n "$PLAYWRIGHT_DOWNLOAD_HOST" ]; then export PLAYWRIGHT_DOWNLOAD_HOST; fi; \
        /opt/venv/bin/python -m playwright install --with-deps chromium; \
        chmod -R a+rX /opt/ms-playwright; \
        rm -rf /var/lib/apt/lists/*; \
    fi

COPY --from=app-builder /opt/venv /opt/venv

RUN groupadd --system --gid "$LET_DOT_WATCH_GID" let-dot-watch \
    && useradd --system --uid "$LET_DOT_WATCH_UID" --gid let-dot-watch --home-dir /data --shell /usr/sbin/nologin let-dot-watch \
    && mkdir -p /data \
    && chown let-dot-watch:let-dot-watch /data \
    && chmod 0700 /data

USER let-dot-watch
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]

ENTRYPOINT ["tini", "--"]
# Inside the container we listen on all interfaces; compose publishes 127.0.0.1:8000 by default.
CMD ["let-dot-watch", "serve", "--host", "0.0.0.0", "--port", "8000"]
