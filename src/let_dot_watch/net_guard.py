"""URL sanitization, SSRF/DNS-pinning HTTP guard, Range resume, and anti-TOCTOU I/O.

Hardens all outbound network and local file boundaries (Invariant I10):
- Dirty share-text URL extraction with 100% credential/userinfo stripping.
- Rejects numeric hashtags like ``#2024`` from ever being parsed as content IDs.
- Validates Douyin 64-bit Snowflake timestamps offline before issuing any request.
- Lossless Bilibili 2024 51-bit BV/AV codec.
- Public-IP-only validator blocking private/loopback/link-local/multicast/reserved/
  cloud-metadata/IPv4-mapped IPv6, obfuscated hex/octal/decimal IPs, and hyphenated
  wildcard DNS (``127-0-0-1.sslip.io``, GHSA-q3h8-73xx-gwqx).
- Async DNS resolution + IP-literal pinning with original ``Host`` header & TLS ``sni_hostname``.
- ``follow_redirects=False`` mode for webhooks and 5-hop re-validated redirect follower.
- Real streaming ``LimitReader`` byte cap and Akamai 2MiB EOF Range-resume downloader.
- Anti-TOCTOU atomic temp write + ``os.open(..., O_NOFOLLOW)`` / ``fstat`` / SHA-256 reader.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import re
import secrets
import socket
import stat
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import aclosing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO, Final
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx

# --------------------------------------------------------------------------
# Exceptions
# --------------------------------------------------------------------------


class NetGuardError(ValueError):
    """Base error raised when a URL, ID, network hop, or file fails security checks."""


class SSRFBlockedError(NetGuardError):
    """Raised when an outbound target resolves to or names a non-public host/IP."""


class RedirectLimitError(NetGuardError):
    """Raised when a redirect chain exceeds the maximum allowed hop count."""


class ByteLimitExceededError(NetGuardError):
    """Raised when a streamed response exceeds the configured byte cap."""


class RangeResumeError(NetGuardError):
    """Raised when a Range-resumed download fails or receives an incompatible response."""


class FileVerificationError(NetGuardError):
    """Raised when an anti-TOCTOU file check (symlink, inode, size, SHA-256) fails."""


# --------------------------------------------------------------------------
# Constants: Bilibili BV/AV, Snowflake, URLs, SSRF Ranges
# --------------------------------------------------------------------------

XOR_CODE: Final[int] = 23442827791579
MASK_CODE: Final[int] = 2251799813685247
MAX_AID: Final[int] = 1 << 51
BV_ALPHABET: Final[str] = "FcwAPNKTMug3GV5Lj7EJnHpWsx4tb8haYeviqBz6rkCy12mUSDQX9RdoZf"
BV_BASE: Final[int] = len(BV_ALPHABET)
BVID_PATTERN: Final[re.Pattern[str]] = re.compile(rf"BV1[{BV_ALPHABET}]{{9}}")
AVID_PATTERN: Final[re.Pattern[str]] = re.compile(r"[aA][vV](\d{1,16})")

SNOWFLAKE_SHIFT: Final[int] = 32
SNOWFLAKE_EPOCH_FLOOR: Final[datetime] = datetime(2016, 1, 1, tzinfo=UTC)
SNOWFLAKE_FUTURE_SKEW: Final[timedelta] = timedelta(minutes=10)
SNOWFLAKE_MAX_ID: Final[int] = (1 << 64) - 1
SNOWFLAKE_MAX_DIGITS: Final[int] = 20

MAX_REDIRECT_HOPS: Final[int] = 5
AKAMAI_RANGE_CHUNK_BYTES: Final[int] = 2 * 1024 * 1024

GLOBAL_UNICAST_V6: Final[ipaddress.IPv6Network] = ipaddress.IPv6Network("2000::/3")
FAKE_IP_NETWORK: Final[ipaddress.IPv4Network] = ipaddress.IPv4Network("198.18.0.0/15")
SPECIAL_V4_NETWORKS: Final[tuple[ipaddress.IPv4Network, ...]] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT / Tailscale
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local & cloud metadata
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    FAKE_IP_NETWORK,  # RFC 2544 benchmark / transparent proxy Fake-IP pool
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
SPECIAL_V6_NETWORKS: Final[tuple[ipaddress.IPv6Network, ...]] = (
    ipaddress.IPv6Network("2001::/23"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("3fff::/20"),
)

BLOCKED_HOSTNAMES: Final[frozenset[str]] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "broadcasthost",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
    }
)
BLOCKED_HOST_SUFFIXES: Final[tuple[str, ...]] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".intranet",
    ".home.arpa",
    ".arpa",
    ".localtest.me",
    ".lvh.me",
    ".vcap.me",
)
WILDCARD_DNS_SUFFIXES: Final[tuple[str, ...]] = (
    ".sslip.io",
    ".nip.io",
    ".xip.io",
)

HOSTNAME_RE: Final[re.Pattern[str]] = re.compile(
    r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*$"
)
NUMERIC_LABEL_RE: Final[re.Pattern[str]] = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)$")
HEX8_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{8}$")

BARE_PLATFORM_HOSTS: Final[tuple[str, ...]] = (
    "www.youtube.com",
    "youtube.com",
    "m.youtube.com",
    "youtu.be",
    "www.bilibili.com",
    "bilibili.com",
    "m.bilibili.com",
    "b23.tv",
    "bili2233.cn",
    "www.xiaohongshu.com",
    "xiaohongshu.com",
    "xhslink.com",
    "www.douyin.com",
    "douyin.com",
    "v.douyin.com",
    "m.douyin.com",
    "www.iesdouyin.com",
    "iesdouyin.com",
    "v.amemv.com",
)
_BARE_HOSTS_PATTERN = "|".join(re.escape(h) for h in BARE_PLATFORM_HOSTS)
URL_IN_TEXT_RE: Final[re.Pattern[str]] = re.compile(
    rf"(?:https?://[^\s<>\"'「」『』【】（）()，。！？、；：]+|"
    rf"(?<![A-Za-z0-9@._\-/])(?:{_BARE_HOSTS_PATTERN})/[^\s<>\"'「」『』【】（）()，。！？、；：]+)",
    re.IGNORECASE,
)
TRAILING_JUNK: Final[str] = ".,;:!?)】」』》\"'，。！？、；：）"

CREDENTIAL_QUERY_KEYS: Final[frozenset[str]] = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "auth",
        "auth_token",
        "api_key",
        "apikey",
        "x-api-key",
        "key",
        "secret",
        "password",
        "passwd",
        "pwd",
        "cookie",
        "sessdata",
        "bili_jct",
    }
)
HASHTAG_RE: Final[re.Pattern[str]] = re.compile(r"^#\d+$")
CONTENT_RANGE_RE: Final[re.Pattern[str]] = re.compile(
    r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", re.IGNORECASE
)

Resolver = Callable[[str, int], Awaitable[list[str]]]


# --------------------------------------------------------------------------
# Dirty share-text URL extraction, credential stripping, #2024 & ID codecs
# --------------------------------------------------------------------------


def strip_url_credentials(url: str, *, strip_query_secrets: bool = True) -> str:
    """Remove any embedded ``user:pass@`` userinfo and sensitive credential query params."""
    text = url.strip()
    if not text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return text

    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]

    query = parts.query
    if strip_query_secrets and query:
        kept = [
            (k, v)
            for k, v in parse_qsl(query, keep_blank_values=True)
            if k.lower() not in CREDENTIAL_QUERY_KEYS
        ]
        query = urlencode(kept)

    return urlunsplit((parts.scheme.lower(), netloc, parts.path, query, ""))


def extract_urls(text: str) -> list[str]:
    """Extract candidate URLs from dirty CJK share text with credentials stripped."""
    if not text:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for match in URL_IN_TEXT_RE.finditer(text):
        raw = match.group(0).rstrip(TRAILING_JUNK)
        if not raw:
            continue
        if "://" not in raw:
            raw = f"https://{raw}"
        cleaned = strip_url_credentials(raw)
        if not cleaned:
            continue
        if cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)
    return found


def extract_first_url(text: str) -> str | None:
    urls = extract_urls(text)
    return urls[0] if urls else None


def is_numeric_hashtag(value: str) -> bool:
    """Return True for numeric hashtags like ``#2024`` that must never become content IDs."""
    return bool(HASHTAG_RE.fullmatch(value.strip()))


def reject_numeric_hashtag_as_id(value: str) -> str:
    """Reject hashtag tokens (such as ``#2024``) when a content/challenge ID is expected."""
    stripped = value.strip()
    if not stripped or stripped.startswith("#"):
        raise NetGuardError(
            f"Hashtag token {value!r} is a tag name, not a numeric content_id (#2024 guard)"
        )
    return stripped


@dataclass(frozen=True, slots=True)
class SnowflakeId:
    value: str
    minted_at: datetime

    @property
    def as_int(self) -> int:
        return int(self.value)


def validate_snowflake_id(
    value: str,
    *,
    now: datetime | None = None,
    epoch_floor: datetime = SNOWFLAKE_EPOCH_FLOOR,
    future_skew: timedelta = SNOWFLAKE_FUTURE_SKEW,
) -> SnowflakeId | None:
    """Validate a 64-bit Snowflake ID offline using its high-32-bit Unix timestamp."""
    text = value.strip()
    if (
        not text
        or text.startswith("#")
        or not text.isascii()
        or not text.isdigit()
        or len(text) > SNOWFLAKE_MAX_DIGITS
    ):
        return None
    number = int(text)
    if number <= 0 or number > SNOWFLAKE_MAX_ID:
        return None
    seconds = number >> SNOWFLAKE_SHIFT
    try:
        minted_at = datetime.fromtimestamp(seconds, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None
    ref_now = datetime.now(UTC) if now is None else now
    if minted_at < epoch_floor or minted_at > ref_now + future_skew:
        return None
    return SnowflakeId(value=text, minted_at=minted_at)


def require_snowflake_id(value: str, *, now: datetime | None = None) -> SnowflakeId:
    """Require a valid Snowflake ID or raise ``NetGuardError`` with zero network requests."""
    reject_numeric_hashtag_as_id(value)
    parsed = validate_snowflake_id(value, now=now)
    if parsed is None:
        raise NetGuardError(f"Invalid Snowflake ID timestamp or range: {value!r}")
    return parsed


def av_to_bv(aid: int) -> str:
    """Encode a Bilibili ``aid`` (``0 < aid < 2^51``) to its canonical ``BV1...`` ID."""
    if isinstance(aid, bool) or not isinstance(aid, int) or not (0 < aid < MAX_AID):
        raise ValueError(f"aid {aid!r} is outside the valid range 1..{MAX_AID - 1}")
    out = list("BV1000000000")
    index = len(out) - 1
    value = (MAX_AID | aid) ^ XOR_CODE
    while value > 0:
        out[index] = BV_ALPHABET[value % BV_BASE]
        value //= BV_BASE
        index -= 1
    out[3], out[9] = out[9], out[3]
    out[4], out[7] = out[7], out[4]
    return "".join(out)


def bv_to_av(bvid: str) -> int:
    """Decode a canonical Bilibili ``BV1...`` ID back to its integer ``aid``."""
    if not BVID_PATTERN.fullmatch(bvid):
        raise ValueError(f"{bvid!r} is not a valid BV1 bvid")
    chars = list(bvid)
    chars[3], chars[9] = chars[9], chars[3]
    chars[4], chars[7] = chars[7], chars[4]
    value = 0
    for ch in chars[3:]:
        value = value * BV_BASE + BV_ALPHABET.index(ch)
    aid = (value & MASK_CODE) ^ XOR_CODE
    if not (0 < aid < MAX_AID):
        raise ValueError(f"{bvid!r} decoded to out-of-range aid {aid}")
    return aid


def normalize_bvid(value: str | int) -> str:
    """Normalize ``BV1...``, ``av170001``, or integer ``aid`` to canonical ``BV1...``."""
    if isinstance(value, int) and not isinstance(value, bool):
        return av_to_bv(value)
    text = reject_numeric_hashtag_as_id(str(value))
    if BVID_PATTERN.fullmatch(text):
        # Verify round-trip canonical encoding
        aid = bv_to_av(text)
        if av_to_bv(aid) != text:
            raise NetGuardError(f"Non-canonical bvid: {value!r}")
        return text
    avid_match = AVID_PATTERN.fullmatch(text)
    digits = avid_match.group(1) if avid_match else (text if text.isascii() and text.isdigit() else None)
    if digits is not None:
        return av_to_bv(int(digits))
    raise NetGuardError(f"Invalid Bilibili video identifier: {value!r}")


# --------------------------------------------------------------------------
# Public IP & Obfuscated Hostname SSRF Validation
# --------------------------------------------------------------------------


def is_fake_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address | str) -> bool:
    """Return True iff ``address`` is an IPv4 address inside RFC 2544 ``198.18.0.0/15`` (Fake-IP)."""
    if isinstance(address, str):
        raw = address.strip().strip("[]")
        if "%" in raw:
            return False
        try:
            addr: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(raw)
        except ValueError:
            return False
    else:
        addr = address
    return isinstance(addr, ipaddress.IPv4Address) and (addr in FAKE_IP_NETWORK)


def is_public_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address | str) -> bool:
    """Return True iff ``address`` is a globally routable public unicast IP."""
    if isinstance(address, str):
        raw = address.strip().strip("[]")
        if "%" in raw:
            return False  # Zone-scoped IPv6 is link-local / non-global
        try:
            addr: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(raw)
        except ValueError:
            return False
    else:
        addr = address

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return is_public_ip(addr.ipv4_mapped)
        if (
            addr not in GLOBAL_UNICAST_V6
            or addr.sixtofour is not None
            or addr.teredo is not None
            or addr.scope_id is not None
            or any(addr in net for net in SPECIAL_V6_NETWORKS)
        ):
            return False
    else:
        if any(addr in net for net in SPECIAL_V4_NETWORKS):
            return False

    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _parse_int_part(part: str) -> int | None:
    """Parse one C ``inet_aton`` style decimal, octal (``0...``), or hex (``0x...``) integer."""
    if not part or not part.isascii():
        return None
    low = part.lower()
    try:
        if low.startswith("0x"):
            if len(low) <= 2 or not all(c in "0123456789abcdef" for c in low[2:]):
                return None
            return int(low, 16)
        if len(low) > 1 and low.startswith("0"):
            if not all(c in "01234567" for c in low):
                return None
            return int(low, 8)
        if not low.isdigit():
            return None
        return int(low, 10)
    except ValueError:
        return None


def parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard and obfuscated IPv4/IPv6 literals (decimal, hex, octal, inet_aton)."""
    cleaned = host.strip().strip("[]").rstrip(".")
    if not cleaned:
        return None

    # Handle zone-scoped IPv6 like fe80::1%eth0
    base = cleaned.split("%", 1)[0]
    try:
        return ipaddress.ip_address(base)
    except ValueError:
        pass

    parts = cleaned.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    nums: list[int] = []
    for p in parts:
        n = _parse_int_part(p)
        if n is None or n < 0:
            return None
        nums.append(n)

    if len(nums) == 1:
        val = nums[0]
        if val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
        return None
    if len(nums) == 2:
        if nums[0] <= 0xFF and nums[1] <= 0xFFFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
        return None
    if len(nums) == 3:
        if nums[0] <= 0xFF and nums[1] <= 0xFF and nums[2] <= 0xFFFF:
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
        return None
    if all(n <= 0xFF for n in nums):
        return ipaddress.IPv4Address(
            (nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]
        )
    return None


def _label_spells_non_public_ip(label: str, *, allow_hex8: bool = False) -> bool:
    """Detect hyphen-encoded wildcard DNS addresses (e.g. ``127-0-0-1.sslip.io``, ``--1.sslip.io``)."""
    parts = label.split("-")
    for start in range(len(parts) - 3):
        window = parts[start : start + 4]
        if not all(1 <= len(p) <= 3 and p.isascii() and p.isdigit() for p in window):
            continue
        try:
            octets = [int(p) for p in window]
            if all(0 <= o <= 255 for o in octets):
                v4 = ipaddress.IPv4Address(".".join(str(o) for o in octets))
                if not is_public_ip(v4):
                    return True
        except ValueError:
            continue

    if "-" in label:
        try:
            v6 = ipaddress.IPv6Address(label.replace("-", ":"))
        except ValueError:
            pass
        else:
            if not is_public_ip(v6):
                return True

    if allow_hex8:
        for seg in parts:
            if HEX8_RE.fullmatch(seg):
                v4 = ipaddress.IPv4Address(int(seg, 16))
                if not is_public_ip(v4):
                    return True
    return False


def is_blocked_hostname(host: str) -> bool:
    """Return True if ``host`` syntactically names a private, local, metadata, or obfuscated non-public host."""
    raw = host.strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return True
    if "%" in raw:
        return True
    name = raw.strip("[]").rstrip(".").lower()
    if not name:
        return True
    if name in BLOCKED_HOSTNAMES or name.endswith(BLOCKED_HOST_SUFFIXES):
        return True

    ip_literal = parse_obfuscated_ip(name)
    if ip_literal is not None:
        return not is_public_ip(ip_literal)

    labels = name.split(".")
    if len(labels) < 2:
        return True  # Single-label intranet host

    is_wildcard_dns = name.endswith(WILDCARD_DNS_SUFFIXES)
    # Check embedded dotted IPv4 inside wildcard domains (e.g. 127.0.0.1.nip.io)
    for idx in range(len(labels) - 3):
        candidate = ".".join(labels[idx : idx + 4])
        embedded = parse_obfuscated_ip(candidate)
        if embedded is not None and not is_public_ip(embedded):
            return True

    if NUMERIC_LABEL_RE.fullmatch(labels[-1]):
        return True

    for label in labels:
        if NUMERIC_LABEL_RE.fullmatch(label):
            if is_wildcard_dns:
                return True
            parsed_num = _parse_int_part(label)
            if parsed_num is not None and (
                label.startswith("0x") or parsed_num >= 0x01000000
            ):
                label_ip = parse_obfuscated_ip(label)
                if label_ip is not None and not is_public_ip(label_ip):
                    return True
        if _label_spells_non_public_ip(label, allow_hex8=is_wildcard_dns):
            return True

    return not HOSTNAME_RE.fullmatch(name)


def validate_outbound_url(
    url: str,
    *,
    https_only: bool = False,
    allowed_ports: frozenset[int] | None = None,
    allowed_domains: frozenset[str] | None = None,
    reject_fragment: bool = False,
) -> httpx.URL:
    """Syntactically validate an outbound URL before DNS resolution (raises ``SSRFBlockedError``)."""
    if (
        not url
        or "\\" in url
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url)
    ):
        raise SSRFBlockedError("URL contains control characters, whitespace, or backslash")
    if reject_fragment and "#" in url:
        raise SSRFBlockedError("Fragment is disallowed in webhook callback URL")

    try:
        parts = urlsplit(url)
        parsed = httpx.URL(url)
    except (ValueError, httpx.InvalidURL) as exc:
        raise SSRFBlockedError(f"Malformed URL: {exc}") from None

    scheme = parts.scheme.lower()
    if https_only:
        if scheme != "https":
            raise SSRFBlockedError(f"HTTPS required, got scheme {scheme!r}")
    elif scheme not in ("http", "https"):
        raise SSRFBlockedError(f"Disallowed scheme {scheme!r}")

    if "@" in parts.netloc or "%" in parts.netloc:
        raise SSRFBlockedError("Userinfo or percent-encoding in URL authority is forbidden")

    try:
        port = parts.port
        raw_host = parts.hostname
    except ValueError:
        raise SSRFBlockedError("Invalid port or hostname in URL") from None

    if not raw_host:
        raise SSRFBlockedError("Missing hostname")
    if port == 0:
        raise SSRFBlockedError("Port 0 is disallowed")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if allowed_ports is not None and effective_port not in allowed_ports:
        raise SSRFBlockedError(f"Port {effective_port} is not in allowed_ports")

    host = raw_host.rstrip(".").lower()
    if is_blocked_hostname(host):
        raise SSRFBlockedError(f"Blocked or non-public hostname: {host!r}")

    if allowed_domains is not None and not any(
        host == dom or host.endswith(f".{dom}") for dom in allowed_domains
    ):
        raise SSRFBlockedError(f"Hostname {host!r} is outside allowed_domains")

    return parsed


async def _default_resolve(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        records = await loop.getaddrinfo(
            host,
            port,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )
    except socket.gaierror as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {host!r}: {exc}") from None
    return list(dict.fromkeys(str(record[4][0]) for record in records))


async def resolve_public_ips(
    host: str,
    port: int,
    *,
    resolver: Resolver | None = None,
    allow_fake_ip: bool = False,
) -> list[str]:
    """Resolve ``host`` and verify EVERY returned IP is globally public (Invariant I10).

    When ``allow_fake_ip=True``, resolved IPv4 addresses in ``198.18.0.0/15`` (transparent
    proxy Fake-IP pool) are additionally permitted ONLY for genuine DNS hostnames (never for
    IP literals, obfuscated IPs, or blocked hostnames). Callers MUST enforce HTTPS + SNI
    certificate verification whenever ``allow_fake_ip=True``.
    """
    clean_host = host.strip().strip("[]").rstrip(".").lower()
    if is_blocked_hostname(clean_host):
        raise SSRFBlockedError(f"Blocked hostname before DNS resolution: {clean_host!r}")

    direct_ip = parse_obfuscated_ip(clean_host)
    if direct_ip is not None:
        if not is_public_ip(direct_ip):
            raise SSRFBlockedError(f"Non-public IP literal: {direct_ip}")
        return [str(direct_ip)]

    resolve_fn = _default_resolve if resolver is None else resolver
    raw_ips = await resolve_fn(clean_host, port)
    ips = list(dict.fromkeys(raw_ips))
    if not ips:
        raise SSRFBlockedError(f"DNS returned no addresses for {clean_host!r}")
    for ip_str in ips:
        if is_public_ip(ip_str):
            continue
        if allow_fake_ip and is_fake_ip(ip_str):
            continue
        raise SSRFBlockedError(
            f"DNS resolved {clean_host!r} to non-public address {ip_str!r}"
        )
    return ips


# --------------------------------------------------------------------------
# DNS-Pinning + SNI HTTPX Client & 5-Hop Validated Redirect Follower
# --------------------------------------------------------------------------


_CROSS_ORIGIN_SENSITIVE_HEADERS: Final[frozenset[str]] = frozenset(
    {"authorization", "cookie", "proxy-authorization"}
)


def _strip_sensitive_headers(headers: dict[str, str]) -> None:
    for h in list(headers.keys()):
        if h.lower() in _CROSS_ORIGIN_SENSITIVE_HEADERS:
            del headers[h]


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write to file descriptor")
        written += n


def _origin_key(url: httpx.URL) -> tuple[str, str, int]:
    scheme = url.scheme.lower()
    host = url.raw_host.decode("ascii").rstrip(".").lower()
    port = url.port if url.port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, port)


def _build_pinned_request(
    method: str,
    url: httpx.URL,
    pinned_ip: str,
    *,
    headers: Mapping[str, str] | None = None,
    content: bytes | None = None,
) -> httpx.Request:
    original_host = url.raw_host.decode("ascii").rstrip(".")
    host_header = url.netloc.decode("ascii")
    merged_headers: dict[str, str] = {}
    if headers:
        for k, v in headers.items():
            if k.lower() != "host":
                merged_headers[k] = v
    merged_headers["Host"] = host_header

    pinned_url = url.copy_with(host=pinned_ip)
    extensions: dict[str, Any] = {}
    if url.scheme.lower() == "https":
        extensions["sni_hostname"] = original_host
    return httpx.Request(
        method,
        pinned_url,
        headers=merged_headers,
        content=content,
        extensions=extensions,
    )


@dataclass(frozen=True, slots=True)
class PinnedResponse:
    status_code: int
    headers: httpx.Headers
    content: bytes
    final_url: str
    pinned_ip: str
    redirects: int = 0


class LimitReader:
    """Real streaming byte cap that never trusts ``Content-Length`` headers."""

    def __init__(self, max_bytes: int) -> None:
        if max_bytes < 0:
            raise ValueError("max_bytes must be non-negative")
        self.max_bytes = max_bytes
        self.bytes_read = 0

    def feed(self, chunk: bytes) -> bytes:
        self.bytes_read += len(chunk)
        if self.bytes_read > self.max_bytes:
            raise ByteLimitExceededError(
                f"Stream exceeded byte cap of {self.max_bytes} bytes (saw {self.bytes_read})"
            )
        return chunk

    async def iter_async(self, stream: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        async for chunk in stream:
            yield self.feed(chunk)

    async def read_all(self, stream: AsyncIterator[bytes]) -> bytes:
        buf = bytearray()
        async for chunk in self.iter_async(stream):
            buf.extend(chunk)
        return bytes(buf)


class PinnedAsyncClient:
    """SSRF-safe HTTP client that pins every dial to a validated public IP with SNI & Host."""

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
        timeout: float = 10.0,
        max_redirects: int = MAX_REDIRECT_HOPS,
        allow_fake_ip: bool = False,
    ) -> None:
        self._transport = transport
        self._owns_transport = transport is None
        self._resolver = resolver
        self._timeout = timeout
        self._max_redirects = max_redirects
        self._allow_fake_ip = allow_fake_ip

    async def __aenter__(self) -> PinnedAsyncClient:
        if self._transport is None:
            self._transport = httpx.AsyncHTTPTransport(trust_env=False)
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._transport is not None and self._owns_transport:
            await self._transport.aclose()
            self._transport = None

    def _get_transport(self) -> httpx.AsyncBaseTransport:
        if self._transport is None:
            self._transport = httpx.AsyncHTTPTransport(trust_env=False)
            self._owns_transport = True
        return self._transport

    async def _send_single_hop(
        self,
        method: str,
        url: httpx.URL,
        *,
        headers: Mapping[str, str] | None = None,
        content: bytes | None = None,
        timeout: float | None = None,
    ) -> tuple[httpx.Response, str]:
        host = url.raw_host.decode("ascii").rstrip(".")
        port = url.port if url.port is not None else (443 if url.scheme == "https" else 80)
        allow_fake = self._allow_fake_ip and (url.scheme.lower() == "https")
        ips = await resolve_public_ips(
            host, port, resolver=self._resolver, allow_fake_ip=allow_fake
        )
        transport = self._get_transport()
        eff_timeout = self._timeout if timeout is None else timeout

        last_exc: Exception | None = None
        for ip in ips:
            request = _build_pinned_request(
                method, url, ip, headers=headers, content=content
            )
            try:
                response = await asyncio.wait_for(
                    transport.handle_async_request(request), timeout=eff_timeout
                )
                return response, ip
            except httpx.ConnectError as exc:
                last_exc = exc
                continue
        if last_exc is not None:
            raise last_exc
        raise SSRFBlockedError(f"Unable to connect to validated public IPs for {host!r}")

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        content: bytes | None = None,
        https_only: bool = False,
        allowed_ports: frozenset[int] | None = None,
        allowed_domains: frozenset[str] | None = None,
        follow_redirects: bool = False,
        max_redirects: int | None = None,
        max_bytes: int = 10 * 1024 * 1024,
        reject_fragment: bool = False,
        timeout: float | None = None,
    ) -> PinnedResponse:
        """Send an SSRF-validated DNS-pinned request with optional 5-hop redirect following."""
        hop_limit = self._max_redirects if max_redirects is None else max_redirects
        current_url = validate_outbound_url(
            url,
            https_only=https_only,
            allowed_ports=allowed_ports,
            allowed_domains=allowed_domains,
            reject_fragment=reject_fragment,
        )
        current_method = method.upper()
        current_content = content
        current_headers = dict(headers or {})
        redirects = 0

        while True:
            response, pinned_ip = await self._send_single_hop(
                current_method,
                current_url,
                headers=current_headers,
                content=current_content,
                timeout=timeout,
            )
            async with aclosing(response):
                if 300 <= response.status_code < 400:
                    location = response.headers.get("location")
                    if not follow_redirects:
                        raise SSRFBlockedError(
                            f"Redirect ({response.status_code}) disallowed for {current_url}"
                        )
                    if not location:
                        raise NetGuardError(
                            f"Redirect {response.status_code} missing Location header"
                        )
                    redirects += 1
                    if redirects > hop_limit:
                        raise RedirectLimitError(
                            f"Exceeded maximum redirect limit of {hop_limit} hops"
                        )
                    next_raw = urljoin(str(current_url), location.strip())
                    next_url = validate_outbound_url(
                        next_raw,
                        https_only=https_only,
                        allowed_ports=allowed_ports,
                        allowed_domains=allowed_domains,
                        reject_fragment=reject_fragment,
                    )
                    if _origin_key(next_url) != _origin_key(current_url):
                        _strip_sensitive_headers(current_headers)
                    if response.status_code == 303 or (
                        response.status_code in (301, 302) and current_method == "POST"
                    ):
                        current_method = "GET"
                        current_content = None
                    current_url = next_url
                    continue

                reader = LimitReader(max_bytes=max_bytes)
                if response.is_stream_consumed:
                    body = reader.feed(response.content)
                else:
                    body = await reader.read_all(response.aiter_raw())
                return PinnedResponse(
                    status_code=response.status_code,
                    headers=response.headers,
                    content=body,
                    final_url=str(current_url),
                    pinned_ip=pinned_ip,
                    redirects=redirects,
                )


async def expand_short_url(
    url: str,
    *,
    max_redirects: int = MAX_REDIRECT_HOPS,
    resolver: Resolver | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout: float = 10.0,
) -> str:
    """Resolve a short URL across at most ``max_redirects`` SSRF-validated hops."""
    current_url = validate_outbound_url(url)
    owns_client = True
    client = PinnedAsyncClient(
        transport=transport,
        resolver=resolver,
        timeout=timeout,
        max_redirects=max_redirects,
    )
    try:
        hops = 0
        while True:
            response, _ = await client._send_single_hop("HEAD", current_url, timeout=timeout)
            async with aclosing(response):
                if response.status_code == 405:
                    # Some short-link hosts reject HEAD; retry with GET without downloading body
                    response_get, _ = await client._send_single_hop(
                        "GET", current_url, headers={"Range": "bytes=0-0"}, timeout=timeout
                    )
                    async with aclosing(response_get):
                        status = response_get.status_code
                        location = response_get.headers.get("location")
                else:
                    status = response.status_code
                    location = response.headers.get("location")

            if 300 <= status < 400 and location:
                hops += 1
                if hops > max_redirects:
                    raise RedirectLimitError(
                        f"Short link exceeded maximum of {max_redirects} redirect hops"
                    )
                next_raw = urljoin(str(current_url), location.strip())
                current_url = validate_outbound_url(next_raw)
                continue
            return strip_url_credentials(str(current_url), strip_query_secrets=False)
    finally:
        if owns_client:
            await client.aclose()


# --------------------------------------------------------------------------
# Akamai 2MiB Range Resume Downloader
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DownloadResult:
    path: Path
    size_bytes: int
    sha256: str
    resumes: int
    final_url: str
    dev: int
    ino: int


def _parse_content_range(header_value: str | None) -> tuple[int, int, int | None] | None:
    if not header_value:
        return None
    m = CONTENT_RANGE_RE.fullmatch(header_value.strip())
    if not m:
        return None
    start = int(m.group(1))
    end = int(m.group(2))
    total = None if m.group(3) == "*" else int(m.group(3))
    return (start, end, total)


async def download_with_range_resume(
    url: str,
    dest_path: Path,
    *,
    max_bytes: int,
    max_resumes: int = 16,
    max_redirects: int = MAX_REDIRECT_HOPS,
    headers: Mapping[str, str] | None = None,
    allowed_domains: frozenset[str] | None = None,
    resolver: Resolver | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    timeout: float = 30.0,
) -> DownloadResult:
    """Download an SSRF-validated media stream with byte cap, Akamai Range resume, and atomic commit."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest_path.parent / f".{dest_path.name}.{secrets.token_hex(8)}.part"
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, 0o600)

    client = PinnedAsyncClient(
        transport=transport,
        resolver=resolver,
        timeout=timeout,
        max_redirects=max_redirects,
    )
    hasher = hashlib.sha256()
    limit_reader = LimitReader(max_bytes=max_bytes)
    bytes_written = 0
    expected_total: int | None = None
    resumes = 0
    current_url = validate_outbound_url(url, allowed_domains=allowed_domains)
    base_headers = dict(headers or {})

    try:
        # Resolve initial redirects (up to max_redirects) on first request or before resume loop
        while True:
            req_headers = dict(base_headers)
            if bytes_written > 0:
                req_headers["Range"] = f"bytes={bytes_written}-"

            # Follow up to max_redirects per attempt with full SSRF validation
            hops = 0
            while True:
                response, _ = await client._send_single_hop(
                    "GET", current_url, headers=req_headers, timeout=timeout
                )
                if 300 <= response.status_code < 400:
                    location = response.headers.get("location")
                    await response.aclose()
                    if not location:
                        raise RangeResumeError("Redirect missing Location header")
                    hops += 1
                    if hops > max_redirects:
                        raise RedirectLimitError(f"Exceeded {max_redirects} redirects")
                    next_raw = urljoin(str(current_url), location.strip())
                    next_url = validate_outbound_url(next_raw, allowed_domains=allowed_domains)
                    if _origin_key(next_url) != _origin_key(current_url):
                        _strip_sensitive_headers(base_headers)
                        _strip_sensitive_headers(req_headers)
                    current_url = next_url
                    continue
                break

            progress_before = bytes_written
            truncated = False
            async with aclosing(response):
                if bytes_written == 0:
                    if response.status_code not in (200, 206):
                        raise RangeResumeError(
                            f"Download failed with HTTP {response.status_code}"
                        )
                    if response.status_code == 206:
                        cr = _parse_content_range(response.headers.get("content-range"))
                        if cr is None or cr[0] != 0:
                            raise RangeResumeError("Unexpected Content-Range on initial fetch")
                        expected_total = cr[2]
                    else:
                        cl = response.headers.get("content-length")
                        if cl is not None and cl.isdigit():
                            expected_total = int(cl)
                else:
                    if response.status_code == 206:
                        cr = _parse_content_range(response.headers.get("content-range"))
                        if cr is None or cr[0] != bytes_written:
                            raise RangeResumeError(
                                f"Range resume mismatch: expected offset {bytes_written}, got {cr}"
                            )
                        if cr[2] is not None:
                            if expected_total is not None and cr[2] != expected_total:
                                raise RangeResumeError("Upstream file size changed during resume")
                            expected_total = cr[2]
                    elif response.status_code == 200:
                        # Server ignored Range; restart cleanly from 0
                        os.ftruncate(fd, 0)
                        os.lseek(fd, 0, os.SEEK_SET)
                        hasher = hashlib.sha256()
                        limit_reader = LimitReader(max_bytes=max_bytes)
                        bytes_written = 0
                        progress_before = 0
                        cl = response.headers.get("content-length")
                        expected_total = int(cl) if (cl is not None and cl.isdigit()) else None
                    elif response.status_code == 416 and expected_total == bytes_written:
                        break
                    else:
                        raise RangeResumeError(
                            f"Unexpected HTTP {response.status_code} during Range resume"
                        )

                if expected_total is not None and expected_total > max_bytes:
                    raise ByteLimitExceededError(
                        f"Declared size {expected_total} exceeds byte cap {max_bytes}"
                    )

                try:
                    if response.is_stream_consumed:
                        raw_body = response.content
                        if raw_body:
                            checked = limit_reader.feed(raw_body)
                            _write_all_fd(fd, checked)
                            hasher.update(checked)
                            bytes_written += len(checked)
                    else:
                        async for chunk in response.aiter_raw():
                            if not chunk:
                                continue
                            checked = limit_reader.feed(chunk)
                            _write_all_fd(fd, checked)
                            hasher.update(checked)
                            bytes_written += len(checked)
                except (httpx.RemoteProtocolError, httpx.ReadError, httpx.StreamError, EOFError):
                    truncated = True

            if expected_total is not None and bytes_written >= expected_total:
                if bytes_written > expected_total:
                    raise RangeResumeError(
                        f"Received {bytes_written} bytes exceeding expected {expected_total}"
                    )
                break

            # Detect clean early EOF (e.g. Akamai 2MiB cut) when expected_total is known
            if expected_total is not None and bytes_written < expected_total:
                truncated = True

            if not truncated:
                # Unknown total length and stream ended cleanly without transport error
                break

            if bytes_written == progress_before:
                raise RangeResumeError("Range resume made zero forward progress")
            resumes += 1
            if resumes > max_resumes:
                raise RangeResumeError(f"Exceeded max_resumes ({max_resumes})")

        os.fsync(fd)
        st = os.fstat(fd)
        os.fchmod(fd, 0o600)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, dest_path)
        return DownloadResult(
            path=dest_path,
            size_bytes=bytes_written,
            sha256=hasher.hexdigest(),
            resumes=resumes,
            final_url=str(current_url),
            dev=st.st_dev,
            ino=st.st_ino,
        )
    except Exception:
        if fd >= 0:
            os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    finally:
        await client.aclose()


# --------------------------------------------------------------------------
# Anti-TOCTOU Atomic Temp + O_NOFOLLOW / fstat File Helpers
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class VerifiedFileMeta:
    dev: int
    ino: int
    size: int
    sha256: str


def write_bytes_atomic(path: Path, data: bytes, *, mode: int = 0o600) -> VerifiedFileMeta:
    """Atomically write ``data`` to ``path`` via ``O_CREAT|O_EXCL|O_NOFOLLOW`` + ``os.replace``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, mode)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write in write_bytes_atomic")
            written += n
        os.fsync(fd)
        os.fchmod(fd, mode)
        st = os.fstat(fd)
    except Exception:
        os.close(fd)
        tmp_path.unlink(missing_ok=True)
        raise
    os.close(fd)
    os.replace(tmp_path, path)
    return VerifiedFileMeta(
        dev=st.st_dev,
        ino=st.st_ino,
        size=st.st_size,
        sha256=hashlib.sha256(data).hexdigest(),
    )


def open_verified_readonly(
    path: Path,
    *,
    expected_sha256: str | None = None,
    expected_ino: int | None = None,
    expected_dev: int | None = None,
    expected_size: int | None = None,
    max_bytes: int | None = None,
) -> tuple[int, VerifiedFileMeta]:
    """Open ``path`` with ``O_NOFOLLOW``, verify ``fstat`` and SHA-256 on the open fd, rewind to 0.

    Eliminates TOCTOU symlink or inode-swap attacks before feeding media bytes to FFmpeg.
    Caller owns closing the returned file descriptor.
    """
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise FileVerificationError(f"Failed to open {path} safely: {exc}") from None

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FileVerificationError(f"Not a regular file: {path}")
        if expected_dev is not None and st.st_dev != expected_dev:
            raise FileVerificationError(
                f"Device mismatch (TOCTOU): expected {expected_dev}, got {st.st_dev}"
            )
        if expected_ino is not None and st.st_ino != expected_ino:
            raise FileVerificationError(
                f"Inode mismatch (TOCTOU): expected {expected_ino}, got {st.st_ino}"
            )
        if expected_size is not None and st.st_size != expected_size:
            raise FileVerificationError(
                f"Size mismatch: expected {expected_size}, got {st.st_size}"
            )
        if max_bytes is not None and st.st_size > max_bytes:
            raise ByteLimitExceededError(
                f"File size {st.st_size} exceeds limit {max_bytes}"
            )

        hasher = hashlib.sha256()
        total_read = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total_read += len(chunk)
            if max_bytes is not None and total_read > max_bytes:
                raise ByteLimitExceededError(
                    f"File read size {total_read} exceeds limit {max_bytes}"
                )
            hasher.update(chunk)

        digest = hasher.hexdigest()
        if expected_sha256 is not None and digest.lower() != expected_sha256.lower():
            raise FileVerificationError(
                f"SHA-256 mismatch (TOCTOU): expected {expected_sha256}, got {digest}"
            )

        os.lseek(fd, 0, os.SEEK_SET)
        return fd, VerifiedFileMeta(dev=st.st_dev, ino=st.st_ino, size=total_read, sha256=digest)
    except Exception:
        os.close(fd)
        raise


@contextmanager
def verified_file_reader(
    path: Path,
    *,
    expected_sha256: str | None = None,
    expected_ino: int | None = None,
    expected_dev: int | None = None,
    expected_size: int | None = None,
    max_bytes: int | None = None,
) -> Any:
    """Context manager yielding ``(BinaryIO, VerifiedFileMeta)`` over a verified ``O_NOFOLLOW`` fd."""
    fd, meta = open_verified_readonly(
        path,
        expected_sha256=expected_sha256,
        expected_ino=expected_ino,
        expected_dev=expected_dev,
        expected_size=expected_size,
        max_bytes=max_bytes,
    )
    stream: BinaryIO = os.fdopen(fd, "rb", closefd=True)
    try:
        yield stream, meta
    finally:
        stream.close()


__all__ = [
    "AKAMAI_RANGE_CHUNK_BYTES",
    "AVID_PATTERN",
    "BVID_PATTERN",
    "FAKE_IP_NETWORK",
    "MAX_AID",
    "MAX_REDIRECT_HOPS",
    "ByteLimitExceededError",
    "DownloadResult",
    "FileVerificationError",
    "LimitReader",
    "NetGuardError",
    "PinnedAsyncClient",
    "PinnedResponse",
    "RangeResumeError",
    "RedirectLimitError",
    "Resolver",
    "SSRFBlockedError",
    "SnowflakeId",
    "VerifiedFileMeta",
    "av_to_bv",
    "bv_to_av",
    "download_with_range_resume",
    "expand_short_url",
    "extract_first_url",
    "extract_urls",
    "is_blocked_hostname",
    "is_fake_ip",
    "is_numeric_hashtag",
    "is_public_ip",
    "normalize_bvid",
    "open_verified_readonly",
    "parse_obfuscated_ip",
    "reject_numeric_hashtag_as_id",
    "require_snowflake_id",
    "resolve_public_ips",
    "strip_url_credentials",
    "validate_outbound_url",
    "validate_snowflake_id",
    "verified_file_reader",
    "write_bytes_atomic",
]
