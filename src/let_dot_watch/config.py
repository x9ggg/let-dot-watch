"""Configuration, 0600 secret storage, and row-level AAD AES-256-GCM encryption.

Security invariants:
- Zero secrets in ``.env``, CLI arguments, or structured logs.
- Every secret file under ``<data_dir>/secrets/`` is created atomically with mode ``0600``
  inside a ``0700`` directory.
- ``mcp.key`` (for ``/mcp/`` and ``mcp-tunnel``) and ``ingest.key`` (for ``POST /api/ingest``)
  are strictly separated and verified in constant time.
- Row-level secrets (MCP callback URLs, webhook signing secrets, platform auth blobs)
  are encrypted with AES-256-GCM using a key derived via HKDF-SHA256 from ``master.key``
  and bound to mandatory non-empty row-level AAD.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import stat
from collections.abc import MutableMapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import structlog
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ConfigDict, Field

from let_dot_watch.platforms.paths import default_bin_dir, default_data_dir, default_logs_dir
from let_dot_watch.platforms.security import (
    atomic_write_private,
    create_secret_exclusive,
    ensure_private_dir,
    file_lock,
    inspect_private_permissions,
    open_nofollow_readonly,
    safe_chmod,
)

SUPPORTED_PLATFORMS: Final[tuple[str, ...]] = ("youtube", "bilibili", "xhs", "douyin")
NONCE_BYTES: Final[int] = 12
KEY_BYTES: Final[int] = 32
MIN_MASTER_KEY_LEN: Final[int] = 32
_KDF_SALT: Final[bytes] = b"let-dot-watch-master-kdf-v1"
_KDF_INFO: Final[bytes] = b"let-dot-watch-row-aes256gcm-v1"

_SECRET_VALUE_RE: Final[re.Pattern[str]] = re.compile(
    r"(let_dot_watch_(?:mcp|ing)_[A-Za-z0-9_\-]+|whsec_[A-Za-z0-9+/=_\-]+|sk-[A-Za-z0-9_\-]{12,}|"
    r"(?:SESSDATA|bili_jct|DedeUserID|a1|web_session|sessionid)=[^;\s]+)",
    re.IGNORECASE,
)
_SENSITIVE_LOG_KEYS: Final[frozenset[str]] = frozenset(
    {
        "authorization",
        "x-api-key",
        "api_key",
        "apikey",
        "mcp_key",
        "ingest_key",
        "openai_key",
        "master_key",
        "signing_secret",
        "secret",
        "password",
        "passwd",
        "cookie",
        "cookies",
        "token",
        "access_token",
        "refresh_token",
    }
)


class SecretError(RuntimeError):
    """Base error for secret storage and cryptographic operations."""


class SecretKeyMissing(SecretError):
    """Raised when a required secret file is missing or too short."""


class Settings(BaseModel):
    """Runtime configuration for ``let-dot-watch``.

    Intentionally contains NO secret fields so settings can be logged or serialized
    safely without any risk of credential disclosure.
    """

    model_config = ConfigDict(extra="ignore")

    data_dir: Path = Field(default_factory=default_data_dir)
    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8000, ge=1, le=65535)
    browser_mode: str = Field(default="auto")

    # N100 dual-lane concurrency and thermal/cache guardrails
    fast_lane_concurrency: int = Field(default=4, ge=1, le=16)
    asr_concurrency: int = Field(default=1, ge=1, le=4)
    asr_num_threads: int = Field(default=3, ge=1, le=16)
    asr_model_dir: Path | None = Field(default=None)
    media_cache_max_bytes: int = Field(default=2 * 1024 * 1024 * 1024, ge=1024 * 1024)
    thermal_limit_mc: int = Field(default=85_000, ge=40_000, le=110_000)
    thermal_cooldown_sec: int = Field(default=30, ge=1, le=600)

    # Dedicated collection polling settings
    poll_interval_fast_sec: int = Field(default=600, ge=60)
    poll_interval_slow_sec: int = Field(default=2700, ge=60)
    poll_jitter_sec: int = Field(default=15, ge=0, le=120)
    incremental_stop_k: int = Field(default=5, ge=2, le=50)

    # Lease / outbox / login lifecycle settings
    lease_duration_sec: int = Field(default=120, ge=10, le=3600)
    outbox_sweep_interval_sec: int = Field(default=30, ge=1, le=600)
    login_session_ttl_sec: int = Field(default=600, ge=60, le=3600)
    login_idle_timeout_sec: int = Field(default=120, ge=30, le=600)

    # Optional non-secret deployment hints
    public_base_url: str = Field(default="")
    youtube_oauth_client_id: str = Field(default="")
    enable_poller: bool = Field(default=True)
    enable_delivery: bool = Field(default=True)
    enable_asr_warmup: bool = Field(default=False)
    allow_fake_ip_proxy: bool = Field(default=False)
    log_level: str = Field(default="INFO")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "let-dot-watch.db"

    @property
    def secrets_dir(self) -> Path:
        return self.data_dir / "secrets"

    @property
    def cache_dir(self) -> Path:
        return self.data_dir / "cache"

    @property
    def profiles_dir(self) -> Path:
        return self.data_dir / "profiles"

    @property
    def models_dir(self) -> Path:
        return self.data_dir / "models"

    @property
    def bin_dir(self) -> Path:
        return default_bin_dir(self.data_dir)

    @property
    def logs_dir(self) -> Path:
        return default_logs_dir(self.data_dir)

    @property
    def effective_asr_model_dir(self) -> Path:
        return self.asr_model_dir if self.asr_model_dir is not None else self.models_dir / "sensevoice"

    def profile_dir_for(self, platform: str) -> Path:
        _validate_platform(platform)
        path = self.profiles_dir / platform
        ensure_private_dir(path)
        return path

    def ensure_dirs(self) -> None:
        ensure_private_dir(self.data_dir)
        ensure_private_dir(self.secrets_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        ensure_private_dir(self.profiles_dir)
        self.models_dir.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_env(cls, *, data_dir: Path | str | None = None) -> Settings:
        """Load non-secret settings from ``LET_DOT_WATCH_*`` environment variables."""
        resolved_data = Path(data_dir) if data_dir is not None else default_data_dir()
        raw_model_dir = os.environ.get("LET_DOT_WATCH_ASR_MODEL_DIR", "").strip()
        raw_browser_mode = os.environ.get("LET_DOT_WATCH_BROWSER_MODE", "auto").strip().lower()
        return cls(
            data_dir=resolved_data,
            host=os.environ.get("LET_DOT_WATCH_HOST", "127.0.0.1"),
            port=int(os.environ.get("LET_DOT_WATCH_PORT", "8000")),
            browser_mode=raw_browser_mode or "auto",
            fast_lane_concurrency=int(os.environ.get("LET_DOT_WATCH_FAST_LANE_CONCURRENCY", "4")),
            asr_concurrency=int(os.environ.get("LET_DOT_WATCH_ASR_CONCURRENCY", "1")),
            asr_num_threads=int(os.environ.get("LET_DOT_WATCH_ASR_NUM_THREADS", "3")),
            asr_model_dir=Path(raw_model_dir) if raw_model_dir else None,
            media_cache_max_bytes=int(
                os.environ.get("LET_DOT_WATCH_MEDIA_CACHE_MAX_BYTES", str(2 * 1024 * 1024 * 1024))
            ),
            thermal_limit_mc=int(os.environ.get("LET_DOT_WATCH_THERMAL_LIMIT_MC", "85000")),
            thermal_cooldown_sec=int(os.environ.get("LET_DOT_WATCH_THERMAL_COOLDOWN_SEC", "30")),
            poll_interval_fast_sec=int(os.environ.get("LET_DOT_WATCH_POLL_INTERVAL_FAST_SEC", "600")),
            poll_interval_slow_sec=int(os.environ.get("LET_DOT_WATCH_POLL_INTERVAL_SLOW_SEC", "2700")),
            public_base_url=os.environ.get("LET_DOT_WATCH_PUBLIC_BASE_URL", ""),
            youtube_oauth_client_id=os.environ.get("LET_DOT_WATCH_YOUTUBE_OAUTH_CLIENT_ID", ""),
            enable_poller=os.environ.get("LET_DOT_WATCH_ENABLE_POLLER", "1").lower()
            not in {"0", "false", "no"},
            enable_delivery=os.environ.get("LET_DOT_WATCH_ENABLE_DELIVERY", "1").lower()
            not in {"0", "false", "no"},
            enable_asr_warmup=os.environ.get("LET_DOT_WATCH_ENABLE_ASR_WARMUP", "0").lower()
            in {"1", "true", "yes"},
            allow_fake_ip_proxy=os.environ.get("LET_DOT_WATCH_ALLOW_FAKE_IP_PROXY", "0").lower()
            in {"1", "true", "yes"},
            log_level=os.environ.get("LET_DOT_WATCH_LOG_LEVEL", "INFO"),
        )


def _validate_platform(platform: str) -> str:
    if platform not in SUPPORTED_PLATFORMS:
        raise ValueError(
            f"Unsupported platform {platform!r}; expected one of {SUPPORTED_PLATFORMS}"
        )
    return platform


def derive_aead_key(master_key: str | bytes) -> bytes:
    """Derive a 32-byte AES-256-GCM key from ``master_key`` via HKDF-SHA256."""
    raw = master_key.encode("utf-8") if isinstance(master_key, str) else bytes(master_key)
    if len(raw) < MIN_MASTER_KEY_LEN:
        raise SecretKeyMissing(
            f"master.key must be at least {MIN_MASTER_KEY_LEN} bytes long"
        )
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=_KDF_SALT,
        info=_KDF_INFO,
    )
    return hkdf.derive(raw)


def encrypt_field(master_key: str | bytes, plaintext: str, *, aad: str) -> bytes:
    """Encrypt ``plaintext`` with AES-256-GCM bound to non-empty row-level ``aad``."""
    if not aad:
        raise ValueError("Row-level AAD must be non-empty")
    aead = AESGCM(derive_aead_key(master_key))
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = aead.encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
    return nonce + ciphertext


def decrypt_field(master_key: str | bytes, payload: bytes, *, aad: str) -> str:
    """Decrypt an AES-256-GCM payload previously encrypted with ``encrypt_field``."""
    if not aad:
        raise ValueError("Row-level AAD must be non-empty")
    if len(payload) < NONCE_BYTES + 16:
        raise ValueError("Ciphertext payload too short")
    aead = AESGCM(derive_aead_key(master_key))
    nonce, ciphertext = payload[:NONCE_BYTES], payload[NONCE_BYTES:]
    plaintext = aead.decrypt(nonce, ciphertext, aad.encode("utf-8"))
    return plaintext.decode("utf-8")


def constant_time_equals(a: str | None, b: str | None) -> bool:
    """Constant-time string comparison; rejects ``None`` or empty inputs."""
    if not a or not b:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def hash_key_id(secret_key: str) -> str:
    """Return a stable non-reversible SHA-256 identifier for a secret key."""
    return hashlib.sha256(secret_key.encode("utf-8")).hexdigest()


def _atomic_write_secret(path: Path, data: bytes) -> None:
    """Write ``data`` atomically to ``path`` with strict private permissions."""
    ensure_private_dir(path.parent)
    atomic_write_private(path, data, mode=0o600)


def _read_secret_bytes(path: Path) -> bytes:
    fd = open_nofollow_readonly(path)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecretError(f"Secret path is not a regular file: {path}")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


@dataclass(frozen=True, slots=True)
class PermissionCheck:
    path: Path
    mode: int
    ok: bool
    mechanism: str = "posix_mode"
    reason: str = ""


class SecretStore:
    """Manages ``0600`` secret files under ``<data_dir>/secrets/``."""

    def __init__(self, secrets_dir: Path | str) -> None:
        self._dir = Path(secrets_dir)

    @property
    def secrets_dir(self) -> Path:
        return self._dir

    @property
    def master_key_path(self) -> Path:
        return self._dir / "master.key"

    @property
    def mcp_key_path(self) -> Path:
        return self._dir / "mcp.key"

    @property
    def ingest_key_path(self) -> Path:
        return self._dir / "ingest.key"

    @property
    def openai_key_path(self) -> Path:
        return self._dir / "openai.key"

    def platform_auth_path(self, platform: str) -> Path:
        _validate_platform(platform)
        return self._dir / f"auth_{platform}.enc"

    def ensure_keys(self) -> dict[str, bool]:
        """Ensure ``master.key``, ``mcp.key``, and ``ingest.key`` exist with private permissions.

        Returns a dict mapping each key filename to ``True`` if newly generated.
        """
        ensure_private_dir(self._dir)
        created: dict[str, bool] = {}

        with file_lock(self._dir / ".keys.lock"):
            if not self.master_key_path.exists():
                if any(self._dir.glob("auth_*.enc")):
                    raise SecretKeyMissing(
                        "master.key missing while encrypted auth files exist; "
                        "refusing to silently regenerate master.key"
                    )
                raw_master = base64.urlsafe_b64encode(secrets.token_bytes(36)).decode("ascii")
                did_create = create_secret_exclusive(
                    self.master_key_path, (raw_master + "\n").encode("ascii"), mode=0o600
                )
                if not did_create:
                    safe_chmod(self.master_key_path, 0o600)
                created["master.key"] = did_create
            else:
                safe_chmod(self.master_key_path, 0o600)
                created["master.key"] = False

            if not self.mcp_key_path.exists():
                mcp_key = f"let_dot_watch_mcp_{secrets.token_urlsafe(32)}"
                did_create = create_secret_exclusive(
                    self.mcp_key_path, (mcp_key + "\n").encode("ascii"), mode=0o600
                )
                if not did_create:
                    safe_chmod(self.mcp_key_path, 0o600)
                created["mcp.key"] = did_create
            else:
                safe_chmod(self.mcp_key_path, 0o600)
                created["mcp.key"] = False

            if not self.ingest_key_path.exists():
                mcp_val = self.get_mcp_key()
                ingest_key = f"let_dot_watch_ing_{secrets.token_urlsafe(32)}"
                while constant_time_equals(ingest_key, mcp_val):
                    ingest_key = f"let_dot_watch_ing_{secrets.token_urlsafe(32)}"
                did_create = create_secret_exclusive(
                    self.ingest_key_path, (ingest_key + "\n").encode("ascii"), mode=0o600
                )
                if not did_create:
                    safe_chmod(self.ingest_key_path, 0o600)
                created["ingest.key"] = did_create
            else:
                safe_chmod(self.ingest_key_path, 0o600)
                created["ingest.key"] = False

            if constant_time_equals(self.get_mcp_key(), self.get_ingest_key()):
                raise SecretError("mcp.key and ingest.key must be strictly distinct")
        return created

    def _read_text_key(self, path: Path, name: str) -> str:
        if not path.exists():
            raise SecretKeyMissing(f"Missing secret file: {name} ({path})")
        value = _read_secret_bytes(path).decode("utf-8").strip()
        if not value:
            raise SecretKeyMissing(f"Empty secret file: {name} ({path})")
        return value

    def get_master_key(self) -> str:
        key = self._read_text_key(self.master_key_path, "master.key")
        if len(key) < MIN_MASTER_KEY_LEN:
            raise SecretKeyMissing(f"master.key shorter than {MIN_MASTER_KEY_LEN} chars")
        return key

    def get_mcp_key(self) -> str:
        return self._read_text_key(self.mcp_key_path, "mcp.key")

    def get_ingest_key(self) -> str:
        return self._read_text_key(self.ingest_key_path, "ingest.key")

    def get_mcp_key_id(self) -> str:
        return hash_key_id(self.get_mcp_key())

    def set_openai_key(self, key: str) -> Path:
        cleaned = key.strip()
        if not cleaned:
            raise ValueError("OpenAI runtime key cannot be empty")
        _atomic_write_secret(self.openai_key_path, (cleaned + "\n").encode("utf-8"))
        return self.openai_key_path

    def get_openai_key(self) -> str | None:
        if not self.openai_key_path.exists():
            return None
        value = _read_secret_bytes(self.openai_key_path).decode("utf-8").strip()
        return value or None

    def has_openai_key(self) -> bool:
        return self.get_openai_key() is not None

    def save_youtube_client(self, client_id: str, client_secret: str) -> None:
        """Store the pair together so a running server never sees a partial update."""
        if not client_id.strip() or not client_secret.strip():
            raise ValueError("YouTube OAuth client ID and secret are required")
        payload = json.dumps([client_id.strip(), client_secret.strip()])
        blob = self.encrypt_field(payload, aad="youtube_oauth_client")
        _atomic_write_secret(self._dir / "auth_youtube_client.enc", blob)

    def youtube_client(self, fallback_id: str = "") -> tuple[str, str]:
        path = self._dir / "auth_youtube_client.enc"
        if path.exists():
            data = json.loads(
                self.decrypt_field(_read_secret_bytes(path), aad="youtube_oauth_client")
            )
            if (
                not isinstance(data, list)
                or len(data) != 2
                or not all(isinstance(value, str) and value for value in data)
            ):
                raise SecretError("Invalid YouTube OAuth client configuration")
            return data[0], data[1]
        # Compatibility with existing installations configured before setup --youtube.
        legacy = self._dir / "youtube_oauth_client_secret.key"
        secret = self._read_text_key(legacy, legacy.name) if fallback_id and legacy.exists() else ""
        return fallback_id.strip(), secret

    def verify_mcp_key(self, candidate: str | None) -> bool:
        """Verify an API key for ``/mcp/`` in constant time."""
        if not candidate:
            return False
        try:
            expected = self.get_mcp_key()
        except SecretKeyMissing:
            return False
        return constant_time_equals(candidate.strip(), expected)

    def verify_ingest_key(self, candidate: str | None) -> bool:
        """Verify an API key for ``/api/ingest`` in constant time."""
        if not candidate:
            return False
        try:
            expected = self.get_ingest_key()
        except SecretKeyMissing:
            return False
        return constant_time_equals(candidate.strip(), expected)

    def encrypt_field(self, plaintext: str, *, aad: str) -> bytes:
        return encrypt_field(self.get_master_key(), plaintext, aad=aad)

    def decrypt_field(self, payload: bytes, *, aad: str) -> str:
        return decrypt_field(self.get_master_key(), payload, aad=aad)

    def save_platform_auth(self, platform: str, payload: dict[str, Any]) -> Path:
        """Encrypt and persist platform auth credentials to ``auth_<platform>.enc`` (0600)."""
        _validate_platform(platform)
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        blob = self.encrypt_field(encoded, aad=f"platform_auth:{platform}")
        path = self.platform_auth_path(platform)
        _atomic_write_secret(path, blob)
        return path

    def load_platform_auth(self, platform: str) -> dict[str, Any] | None:
        """Decrypt and load platform auth credentials, or return ``None`` if absent."""
        path = self.platform_auth_path(platform)
        if not path.exists():
            return None
        blob = _read_secret_bytes(path)
        plaintext = self.decrypt_field(blob, aad=f"platform_auth:{platform}")
        parsed = json.loads(plaintext)
        if not isinstance(parsed, dict):
            raise SecretError(f"Invalid platform auth payload for {platform}")
        return parsed

    def delete_platform_auth(self, platform: str) -> bool:
        path = self.platform_auth_path(platform)
        if path.exists():
            path.unlink()
            return True
        return False

    def has_platform_auth(self, platform: str) -> bool:
        return self.platform_auth_path(platform).exists()

    def check_permissions(self) -> list[PermissionCheck]:
        """Verify directory and all secret files disallow group/other access."""
        results: list[PermissionCheck] = []
        if self._dir.exists():
            dir_audit = inspect_private_permissions(self._dir, is_dir=True)
            results.append(
                PermissionCheck(
                    path=dir_audit.path,
                    mode=dir_audit.mode,
                    ok=dir_audit.ok,
                    mechanism=dir_audit.mechanism,
                    reason=dir_audit.reason,
                )
            )
            for entry in sorted(self._dir.iterdir()):
                if entry.name.startswith("."):
                    continue
                audit = inspect_private_permissions(entry, is_dir=False)
                results.append(
                    PermissionCheck(
                        path=audit.path,
                        mode=audit.mode,
                        ok=audit.ok,
                        mechanism=audit.mechanism,
                        reason=audit.reason,
                    )
                )
        return results


def redact_secrets(value: Any) -> Any:
    """Recursively scrub secret-looking tokens and fields before logging."""
    if isinstance(value, str):
        return _SECRET_VALUE_RE.sub("[REDACTED]", value)
    if isinstance(value, dict):
        sanitized: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in _SENSITIVE_LOG_KEYS:
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = redact_secrets(v)
        return sanitized
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_secrets(item) for item in value)
    return value


def _redact_structlog_processor(
    _logger: Any, _method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    for key in list(event_dict.keys()):
        if key.lower() in _SENSITIVE_LOG_KEYS:
            event_dict[key] = "[REDACTED]"
        else:
            event_dict[key] = redact_secrets(event_dict[key])
    return event_dict


_URL_LOGGING_LIBRARIES: Final[tuple[str, ...]] = ("httpx", "httpcore")


def configure_logging(level: str = "INFO") -> None:
    """Configure structlog with automatic secret redaction."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(level=numeric_level, format="%(message)s")
    # httpx/httpcore log every request URL (query string included) at INFO, which would
    # leak one-time login material such as Bilibili ``qrcode_key`` into service logs.
    for noisy in _URL_LOGGING_LIBRARIES:
        logging.getLogger(noisy).setLevel(max(numeric_level, logging.WARNING))
    structlog.configure(
        processors=[
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.stdlib.add_log_level,
            _redact_structlog_processor,
            structlog.processors.JSONRenderer(ensure_ascii=False),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(numeric_level),
        cache_logger_on_first_use=True,
    )


__all__ = [
    "KEY_BYTES",
    "MIN_MASTER_KEY_LEN",
    "NONCE_BYTES",
    "SUPPORTED_PLATFORMS",
    "PermissionCheck",
    "SecretError",
    "SecretKeyMissing",
    "SecretStore",
    "Settings",
    "configure_logging",
    "constant_time_equals",
    "decrypt_field",
    "derive_aead_key",
    "encrypt_field",
    "hash_key_id",
    "redact_secrets",
]
