"""Hypothesis property tests for URL sanitization, SSRF, BV/AV, Snowflake, and anti-TOCTOU.

Covers historical bugs and invariants (SPEC §7 & §8):
- GHSA-q3h8-73xx-gwqx (``127-0-0-1.sslip.io`` hyphenated wildcard DNS & obfuscated IPs)
- #2024 (numeric hashtags like ``#2024`` must never be parsed as content IDs)
- DevTools credential leakage (100% userinfo & sensitive query param stripping)
- Redirect chain SSRF escape & 5-hop limit + webhook redirect ban
- DNS rebinding & DNS pinning with original ``Host`` header and TLS ``sni_hostname``
- Bilibili 2024 51-bit BV/AV lossless bijection
- Douyin 64-bit Snowflake offline timestamp validation (0 network requests on invalid IDs)
- Real byte-cap ``LimitReader``, Akamai Range resume, and anti-TOCTOU ``O_NOFOLLOW``/``fstat``
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import subprocess
import tempfile
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import httpx
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from let_dot_watch.config import Settings
from let_dot_watch.net_guard import (
    FAKE_IP_NETWORK,
    MAX_AID,
    ByteLimitExceededError,
    FileVerificationError,
    LimitReader,
    NetGuardError,
    PinnedAsyncClient,
    RedirectLimitError,
    SSRFBlockedError,
    av_to_bv,
    bv_to_av,
    download_with_range_resume,
    extract_urls,
    is_blocked_hostname,
    is_fake_ip,
    is_numeric_hashtag,
    is_public_ip,
    normalize_bvid,
    open_verified_readonly,
    parse_obfuscated_ip,
    reject_numeric_hashtag_as_id,
    require_snowflake_id,
    resolve_public_ips,
    strip_url_credentials,
    validate_outbound_url,
    validate_snowflake_id,
    write_bytes_atomic,
)

# --------------------------------------------------------------------------
# Strategies
# --------------------------------------------------------------------------

NON_PUBLIC_V4_NETWORKS = [
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
]


@st.composite
def non_public_ipv4(draw: st.DrawFn) -> ipaddress.IPv4Address:
    net = draw(st.sampled_from(NON_PUBLIC_V4_NETWORKS))
    offset = draw(st.integers(min_value=0, max_value=net.num_addresses - 1))
    return ipaddress.IPv4Address(int(net.network_address) + offset)


NON_PUBLIC_V6_EXAMPLES = [
    "::1",
    "::",
    "fe80::1",
    "fe80::dead:beef",
    "fc00::1",
    "fd12:3456:789a::1",
    "ff02::1",
    "2001:db8::1",
    "2001:0::1",
    "2002:7f00:0001::1",
    "3fff::1",
]

SAFE_TOKEN = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
    min_size=3,
    max_size=24,
)
CJK_NOISE = st.text(
    alphabet="复制打开抖音看看这个视频太精彩了小红书哔哩哔哩！，。【】（）#2024 \n\t",
    min_size=0,
    max_size=40,
)
PUBLIC_HOSTS = st.sampled_from(
    [
        "www.youtube.com",
        "youtu.be",
        "www.bilibili.com",
        "b23.tv",
        "www.xiaohongshu.com",
        "xhslink.com",
        "www.douyin.com",
        "v.douyin.com",
    ]
)


# --------------------------------------------------------------------------
# 1. Dirty share-text URL extraction & 100% credential stripping
# --------------------------------------------------------------------------


@given(
    prefix=CJK_NOISE,
    suffix=CJK_NOISE,
    user=SAFE_TOKEN,
    password=SAFE_TOKEN,
    secret_val=SAFE_TOKEN,
    host=PUBLIC_HOSTS,
    slug=SAFE_TOKEN,
    safe_val=SAFE_TOKEN,
)
@settings(max_examples=80, deadline=None)
def test_prop_dirty_share_text_strips_credentials_100_percent(
    prefix: str,
    suffix: str,
    user: str,
    password: str,
    secret_val: str,
    host: str,
    slug: str,
    safe_val: str,
) -> None:
    dirty_url = (
        f"https://{user}:{password}@{host}/video/{slug}"
        f"?v={safe_val}&token={secret_val}&access_token={secret_val}&SESSDATA={secret_val}#2024"
    )
    share_text = f"{prefix} {dirty_url}。{suffix}"
    urls = extract_urls(share_text)
    assert len(urls) >= 1
    cleaned = urls[0]
    parts = urlsplit(cleaned)

    # Zero userinfo or embedded credentials may survive
    assert "@" not in parts.netloc
    assert parts.hostname == host
    assert parts.fragment == ""
    query_keys = {k.lower() for k, _ in parse_qsl(parts.query)}
    assert "token" not in query_keys
    assert "access_token" not in query_keys
    assert "sessdata" not in query_keys
    assert dict(parse_qsl(parts.query)).get("v") == safe_val
    # Strict outbound validation rejects raw credentialed URLs directly
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(dirty_url)


@given(user=SAFE_TOKEN, host=PUBLIC_HOSTS, path=SAFE_TOKEN)
@settings(max_examples=50, deadline=None)
def test_prop_strip_url_credentials_idempotent(user: str, host: str, path: str) -> None:
    raw = f"https://{user}:topsecret@{host}/{path}?api_key=leaked&p=2"
    once = strip_url_credentials(raw)
    twice = strip_url_credentials(once)
    assert once == twice
    assert "topsecret" not in once
    assert "leaked" not in once
    assert "p=2" in once


# --------------------------------------------------------------------------
# 2. #2024 numeric hashtag guard
# --------------------------------------------------------------------------


@given(digits=st.integers(min_value=0, max_value=10**19))
@settings(max_examples=80, deadline=None)
def test_prop_numeric_hashtag_never_parsed_as_id(digits: int) -> None:
    tag = f"#{digits}"
    assert is_numeric_hashtag(tag)
    with pytest.raises(NetGuardError):
        reject_numeric_hashtag_as_id(tag)
    assert validate_snowflake_id(tag) is None
    with pytest.raises(NetGuardError):
        require_snowflake_id(tag)
    with pytest.raises(NetGuardError):
        normalize_bvid(tag)


def test_hashtag_2024_explicit_regression() -> None:
    assert is_numeric_hashtag("#2024")
    assert extract_urls("超棒合集 #2024 #2025 快来看") == []
    urls = extract_urls("年度总结 #2024 https://www.bilibili.com/video/BV1xx411c7mD #2024")
    assert urls == ["https://www.bilibili.com/video/BV1xx411c7mD"]


# --------------------------------------------------------------------------
# 3. Lossless Bilibili BV/AV codec identity
# --------------------------------------------------------------------------


@given(
    aid=st.one_of(
        st.integers(min_value=1, max_value=1_000_000),
        st.integers(min_value=1, max_value=MAX_AID - 1),
    )
)
@settings(max_examples=200, deadline=None)
def test_prop_bv_av_lossless_bijection(aid: int) -> None:
    bvid = av_to_bv(aid)
    assert bvid.startswith("BV1")
    assert len(bvid) == 12
    assert bv_to_av(bvid) == aid
    assert av_to_bv(bv_to_av(bvid)) == bvid
    assert normalize_bvid(aid) == bvid
    assert normalize_bvid(f"av{aid}") == bvid
    assert normalize_bvid(f"AV{aid}") == bvid
    assert normalize_bvid(bvid) == bvid


def test_bv_av_known_golden_vectors_and_bounds() -> None:
    assert av_to_bv(2) == "BV1xx411c7mD"
    assert bv_to_av("BV1xx411c7mD") == 2
    assert av_to_bv(170001) == "BV17x411w7KC"
    assert bv_to_av("BV17x411w7KC") == 170001
    with pytest.raises(ValueError):
        av_to_bv(0)
    with pytest.raises(ValueError):
        av_to_bv(MAX_AID)
    with pytest.raises(ValueError):
        bv_to_av("bv1xx411c7mD")  # lowercase prefix invalid


# --------------------------------------------------------------------------
# 4. Offline Snowflake timestamp validation (zero network calls)
# --------------------------------------------------------------------------


@given(
    offset_sec=st.integers(min_value=0, max_value=8 * 365 * 86400),
    low_bits=st.integers(min_value=0, max_value=(1 << 32) - 1),
)
@settings(max_examples=100, deadline=None)
def test_prop_snowflake_valid_window_roundtrips(offset_sec: int, low_bits: int) -> None:
    fixed_now = datetime(2026, 12, 19, tzinfo=UTC)
    epoch_start = int(datetime(2016, 1, 1, tzinfo=UTC).timestamp())
    ts = epoch_start + offset_sec
    raw_id = str((ts << 32) | low_bits)
    parsed = validate_snowflake_id(raw_id, now=fixed_now)
    assert parsed is not None
    assert parsed.value == raw_id
    assert int(parsed.minted_at.timestamp()) == ts


@given(
    bad_ts=st.one_of(
        st.integers(min_value=0, max_value=int(datetime(2015, 12, 31, 23, 59, 59, tzinfo=UTC).timestamp())),
        st.integers(min_value=int(datetime(2027, 1, 1, tzinfo=UTC).timestamp()), max_value=(1 << 32) - 1),
    ),
    low_bits=st.integers(min_value=0, max_value=(1 << 32) - 1),
)
@settings(max_examples=100, deadline=None)
def test_prop_snowflake_out_of_window_rejected_offline(bad_ts: int, low_bits: int) -> None:
    fixed_now = datetime(2026, 12, 19, tzinfo=UTC)
    raw_id = str((bad_ts << 32) | low_bits)
    assert validate_snowflake_id(raw_id, now=fixed_now) is None
    with pytest.raises(NetGuardError):
        require_snowflake_id(raw_id, now=fixed_now)


def test_snowflake_rejects_fullwidth_digits_and_overflow() -> None:
    assert validate_snowflake_id("７２５５７１６７６３１１８２２６７１５") is None
    assert validate_snowflake_id(str(1 << 64)) is None
    assert validate_snowflake_id("-7255716763118226715") is None


# --------------------------------------------------------------------------
# 5. SSRF: non-public & obfuscated IPs + GHSA-q3h8-73xx-gwqx (Invariant I10)
# --------------------------------------------------------------------------


@given(ip=non_public_ipv4())
@settings(max_examples=120, deadline=None)
def test_prop_non_public_ipv4_all_obfuscations_rejected(ip: ipaddress.IPv4Address) -> None:
    ip_int = int(ip)
    octets = list(ip.packed)
    variants = [
        str(ip),
        str(ip_int),  # decimal integer (e.g. 2130706433)
        hex(ip_int),  # hex integer (e.g. 0x7f000001)
        f"0{ip_int:o}",  # octal integer
        ".".join(f"0x{b:02x}" for b in octets),  # dotted hex
        ".".join(f"0{b:o}" for b in octets),  # dotted octal
        f"::ffff:{ip}",  # IPv4-mapped IPv6
        f"[::ffff:{ip}]",  # bracketed IPv4-mapped IPv6
        f"{'-'.join(str(b) for b in octets)}.sslip.io",  # GHSA-q3h8-73xx-gwqx
        f"app-{'-'.join(str(b) for b in octets)}.nip.io",  # prefixed wildcard DNS
        f"{ip_int:08x}.nip.io",  # hex wildcard DNS
        f"{ip}.xip.io",  # dotted wildcard DNS
    ]
    assert not is_public_ip(ip)
    assert not is_public_ip(f"::ffff:{ip}")
    for host in variants:
        assert is_blocked_hostname(host), f"Failed to block obfuscated host {host!r} for {ip}"
        url_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
        with pytest.raises(SSRFBlockedError):
            validate_outbound_url(f"https://{url_host}/callback")


@pytest.mark.parametrize("v6", NON_PUBLIC_V6_EXAMPLES)
def test_non_public_ipv6_and_wildcard_rejected(v6: str) -> None:
    assert not is_public_ip(v6)
    assert is_blocked_hostname(v6)
    assert is_blocked_hostname(f"[{v6}]")
    with pytest.raises(SSRFBlockedError):
        validate_outbound_url(f"https://[{v6}]/")
    # sslip.io IPv6 hyphen spelling
    hyphen_label = v6.replace(":", "-")
    assert is_blocked_hostname(f"{hyphen_label}.sslip.io")


def test_public_ips_and_hosts_allowed() -> None:
    for ip in ("1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"):
        assert is_public_ip(ip)
        assert not is_blocked_hostname(ip)
    assert not is_blocked_hostname("ec2-54-12-34-56.compute-1.amazonaws.com")
    # Numeric CDN subdomains must remain allowed while obfuscated IPs/numeric TLDs stay blocked
    for ok_host in ("01.cdn.example.com", "3.bilivideo.com", "42.hdslb.com"):
        assert not is_blocked_hostname(ok_host)
        validate_outbound_url(f"https://{ok_host}/video.m4s")
    for bad_host in (
        "2130706433.evil.com",
        "0x7f000001.evil.com",
        "017700000001.evil.com",
        "evil.127",
        "2130706433.nip.io",
        "0x7f000001.sslip.io",
    ):
        assert is_blocked_hostname(bad_host)
    assert parse_obfuscated_ip("0x7f000001") == ipaddress.IPv4Address("127.0.0.1")
    assert parse_obfuscated_ip("0177.0.0.1") == ipaddress.IPv4Address("127.0.0.1")
    assert parse_obfuscated_ip("2130706433") == ipaddress.IPv4Address("127.0.0.1")


@given(priv=non_public_ipv4())
@settings(max_examples=40, deadline=None)
def test_prop_resolve_public_ips_rejects_mixed_public_and_private_dns(
    priv: ipaddress.IPv4Address,
) -> None:
    async def rebinding_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", str(priv)]

    with pytest.raises(SSRFBlockedError):
        asyncio.run(resolve_public_ips("rebind.example.com", 443, resolver=rebinding_resolver))


# --------------------------------------------------------------------------
# 6. DNS-Pinning + SNI + Host header + 5-Hop Validated Redirects
# --------------------------------------------------------------------------


class _RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, handler: object) -> None:
        self._handler = handler
        self.recorded: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.recorded.append(request)
        fn = self._handler
        assert callable(fn)
        return fn(request)  # type: ignore[no-any-return]


@given(
    hop_count=st.integers(min_value=0, max_value=8),
    poison_hop=st.one_of(st.none(), st.integers(min_value=0, max_value=7)),
    priv_ip=non_public_ipv4(),
)
@settings(max_examples=60, deadline=None)
def test_prop_redirect_chain_enforces_hop_limit_ssrf_and_dns_pinning(
    hop_count: int,
    poison_hop: int | None,
    priv_ip: ipaddress.IPv4Address,
) -> None:
    # Build deterministic redirect chain: h0.example.com -> h1.example.com -> ... -> final
    effective_poison = poison_hop if (poison_hop is not None and poison_hop <= hop_count) else None

    async def resolver(host: str, _port: int) -> list[str]:
        if effective_poison is not None and host == f"h{effective_poison}.example.com":
            return [str(priv_ip)]
        return ["93.184.216.34"]

    def handler(request: httpx.Request) -> httpx.Response:
        # Every single dialed request MUST target a validated public IP literal, NEVER hostname!
        dialed_host = request.url.raw_host.decode("ascii")
        assert is_public_ip(dialed_host)
        orig_host = request.headers["Host"]
        assert request.extensions.get("sni_hostname") == orig_host
        idx = int(orig_host.split(".")[0][1:])
        if idx < hop_count:
            return httpx.Response(
                302,
                headers={"Location": f"https://h{idx + 1}.example.com/step"},
            )
        return httpx.Response(200, content=b"ok-final")

    async def _run() -> None:
        transport = _RecordingTransport(handler)
        async with PinnedAsyncClient(transport=transport, resolver=resolver, max_redirects=5) as cli:
            # Webhook mode (follow_redirects=False) must reject any redirect immediately
            if effective_poison == 0 or hop_count >= 1:
                with pytest.raises(SSRFBlockedError):
                    await cli.request("POST", "https://h0.example.com/hook", follow_redirects=False)

            transport.recorded.clear()
            # Follow-redirects mode (up to 5 hops)
            if effective_poison is not None and effective_poison <= 5:
                with pytest.raises(SSRFBlockedError):
                    await cli.request(
                        "GET",
                        "https://h0.example.com/start",
                        headers={"Authorization": "Bearer topsecret"},
                        follow_redirects=True,
                    )
            elif hop_count > 5:
                with pytest.raises(RedirectLimitError):
                    await cli.request(
                        "GET",
                        "https://h0.example.com/start",
                        headers={"Authorization": "Bearer topsecret"},
                        follow_redirects=True,
                    )
            else:
                resp = await cli.request(
                    "GET",
                    "https://h0.example.com/start",
                    headers={"Authorization": "Bearer topsecret"},
                    follow_redirects=True,
                )
                assert resp.status_code == 200
                assert resp.content == b"ok-final"
                assert resp.redirects == hop_count
                assert resp.pinned_ip == "93.184.216.34"
                # Cross-origin hops strip Authorization header
                for req in transport.recorded[1:]:
                    assert "authorization" not in {k.lower() for k in req.headers}

    asyncio.run(_run())


# --------------------------------------------------------------------------
# 7. Real Byte-Cap LimitReader, Akamai Range Resume & Anti-TOCTOU
# --------------------------------------------------------------------------


@given(
    chunks=st.lists(st.binary(min_size=1, max_size=256), min_size=1, max_size=20),
    cap=st.integers(min_value=0, max_value=2048),
)
@settings(max_examples=80, deadline=None)
def test_prop_limit_reader_enforces_exact_byte_cap(chunks: list[bytes], cap: int) -> None:
    total = sum(len(c) for c in chunks)

    async def stream() -> AsyncIterator[bytes]:
        for c in chunks:
            yield c

    async def _run() -> None:
        reader = LimitReader(max_bytes=cap)
        if total <= cap:
            out = await reader.read_all(stream())
            assert out == b"".join(chunks)
            assert reader.bytes_read == total
        else:
            with pytest.raises(ByteLimitExceededError):
                await reader.read_all(stream())

    asyncio.run(_run())


class _DropStream(httpx.AsyncByteStream):
    def __init__(self, data: bytes, *, raise_eof: bool) -> None:
        self._data = data
        self._raise_eof = raise_eof

    async def __aiter__(self) -> AsyncIterator[bytes]:
        if self._data:
            yield self._data
        if self._raise_eof:
            raise httpx.RemoteProtocolError("Akamai early EOF cut")

    async def aclose(self) -> None:
        return None


@given(
    payload=st.binary(min_size=16, max_size=8192),
    cut_fractions=st.lists(
        st.floats(min_value=0.05, max_value=0.95, allow_nan=False, allow_infinity=False),
        min_size=1,
        max_size=3,
    ),
)
@settings(
    max_examples=40,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
def test_prop_akamai_range_resume_matches_sha256_byte_for_byte(
    payload: bytes,
    cut_fractions: list[float],
) -> None:
    expected_sha = hashlib.sha256(payload).hexdigest()
    cut_points = sorted({max(1, min(len(payload) - 1, int(len(payload) * f))) for f in cut_fractions})
    attempt = {"n": 0}

    async def resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    def handler(request: httpx.Request) -> httpx.Response:
        rng = request.headers.get("Range")
        start = 0
        if rng and rng.startswith("bytes="):
            start = int(rng[len("bytes=") :].split("-")[0])
        idx = attempt["n"]
        attempt["n"] += 1
        if idx < len(cut_points) and cut_points[idx] > start:
            end_cut = cut_points[idx]
            piece = payload[start:end_cut]
            status = 200 if start == 0 else 206
            headers = (
                {"Content-Length": str(len(payload))}
                if status == 200
                else {
                    "Content-Range": f"bytes {start}-{len(payload) - 1}/{len(payload)}",
                    "Content-Length": str(len(payload) - start),
                }
            )
            return httpx.Response(status, headers=headers, stream=_DropStream(piece, raise_eof=True))
        piece = payload[start:]
        status = 200 if start == 0 else 206
        headers = (
            {"Content-Length": str(len(payload))}
            if status == 200
            else {
                "Content-Range": f"bytes {start}-{len(payload) - 1}/{len(payload)}",
                "Content-Length": str(len(piece)),
            }
        )
        return httpx.Response(status, headers=headers, stream=_DropStream(piece, raise_eof=False))

    async def _run() -> None:
        with tempfile.TemporaryDirectory() as d:
            dest = Path(d) / "audio.m4s"
            transport = _RecordingTransport(handler)
            res = await download_with_range_resume(
                "https://cdn.example.com/stream.m4s",
                dest,
                max_bytes=len(payload) + 1024,
                resolver=resolver,
                transport=transport,
            )
            assert res.size_bytes == len(payload)
            assert res.sha256 == expected_sha
            assert dest.read_bytes() == payload
            assert res.resumes >= 1

    asyncio.run(_run())


def test_anti_toctou_detects_symlink_inode_swap_and_tamper(tmp_path: Path) -> None:
    target = tmp_path / "media.bin"
    meta = write_bytes_atomic(target, b"original-audio-bytes")

    # Happy path returns rewound fd matching meta
    fd, verified = open_verified_readonly(
        target,
        expected_sha256=meta.sha256,
        expected_ino=meta.ino,
        expected_dev=meta.dev,
        expected_size=meta.size,
    )
    try:
        assert verified == meta
        assert os.read(fd, 1024) == b"original-audio-bytes"
    finally:
        os.close(fd)

    # Atomic swap with same size different inode/content -> rejected!
    write_bytes_atomic(target, b"tampered-audio-bytes")
    with pytest.raises(FileVerificationError):
        open_verified_readonly(target, expected_ino=meta.ino)
    with pytest.raises(FileVerificationError):
        open_verified_readonly(target, expected_sha256=meta.sha256)

    # Symlink / NTFS reparse point attack -> rejected atomically!
    secret_file = tmp_path / "other.key"
    secret_file.write_bytes(b"secret")
    link = tmp_path / "evil_link.bin"
    try:
        link.symlink_to(secret_file)
    except OSError as exc:
        if os.name == "nt" and getattr(exc, "winerror", None) == 1314:
            # Unprivileged Windows without Developer Mode: test NTFS junction reparse point.
            target_dir = tmp_path / "secret_dir"
            target_dir.mkdir()
            junction = tmp_path / "evil_junction"
            subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction), str(target_dir)],
                check=True,
                capture_output=True,
            )
            with pytest.raises(FileVerificationError):
                open_verified_readonly(junction)
        else:
            raise
    else:
        with pytest.raises(FileVerificationError):
            open_verified_readonly(link)


async def test_range_resume_strips_sensitive_headers_persistently_after_cross_origin_redirect(
    tmp_path: Path,
) -> None:
    payload = b"0123456789abcdef" * 16
    cdn_requests: list[httpx.Request] = []
    cdn_attempt = {"n": 0}

    async def resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34"]

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.headers["Host"]
        if host == "origin.example.com":
            return httpx.Response(302, headers={"Location": "https://cdn.other.example.com/a.m4s"})
        cdn_requests.append(request)
        hdr_keys = {k.lower() for k in request.headers}
        assert "authorization" not in hdr_keys
        assert "cookie" not in hdr_keys
        assert "proxy-authorization" not in hdr_keys
        if cdn_attempt["n"] == 0:
            cdn_attempt["n"] += 1
            return httpx.Response(
                200,
                headers={"Content-Length": str(len(payload))},
                stream=_DropStream(payload[:64], raise_eof=True),
            )
        assert request.headers.get("Range") == "bytes=64-"
        return httpx.Response(
            206,
            headers={
                "Content-Range": f"bytes 64-{len(payload) - 1}/{len(payload)}",
                "Content-Length": str(len(payload) - 64),
            },
            stream=_DropStream(payload[64:], raise_eof=False),
        )

    transport = _RecordingTransport(handler)
    dest = tmp_path / "resumed.m4s"
    res = await download_with_range_resume(
        "https://origin.example.com/download",
        dest,
        max_bytes=len(payload) + 64,
        headers={
            "Authorization": "Bearer secret-token",
            "Cookie": "SESSDATA=secret-cookie",
            "Proxy-Authorization": "Basic secret-proxy",
            "Referer": "https://www.bilibili.com/",
        },
        resolver=resolver,
        transport=transport,
    )
    assert res.resumes == 1
    assert len(cdn_requests) == 2
    assert dest.read_bytes() == payload
    assert all(r.headers.get("Referer") == "https://www.bilibili.com/" for r in cdn_requests)


async def test_fake_ip_proxy_opt_in_strictly_guarded(monkeypatch: pytest.MonkeyPatch) -> None:
    # Settings default MUST be False; env opt-in enables it
    monkeypatch.delenv("LET_DOT_WATCH_ALLOW_FAKE_IP_PROXY", raising=False)
    assert Settings.from_env().allow_fake_ip_proxy is False
    monkeypatch.setenv("LET_DOT_WATCH_ALLOW_FAKE_IP_PROXY", "1")
    assert Settings.from_env().allow_fake_ip_proxy is True

    # is_public_ip() MUST stay 100% strict on 198.18.0.0/15
    assert ipaddress.IPv4Address("198.18.0.6") in FAKE_IP_NETWORK
    assert not is_public_ip("198.18.0.6")
    assert is_fake_ip("198.18.0.6")
    assert is_fake_ip("198.19.255.254")
    assert not is_fake_ip("127.0.0.1")
    assert not is_fake_ip("192.168.1.10")
    assert not is_fake_ip("169.254.169.254")
    assert not is_fake_ip("::ffff:198.18.0.6")
    assert not is_fake_ip("93.184.216.34")

    async def fake_ip_resolver(_host: str, _port: int) -> list[str]:
        return ["198.18.0.6"]

    # Default allow_fake_ip=False STILL blocks 198.18.0.6
    with pytest.raises(SSRFBlockedError):
        await resolve_public_ips("api.openai.com", 443, resolver=fake_ip_resolver)

    def ok_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.raw_host.decode("ascii") == "198.18.0.6"
        assert request.headers["Host"] == "api.openai.com"
        assert request.extensions.get("sni_hostname") == "api.openai.com"
        return httpx.Response(200, content=b'{"challenge":"ok"}')

    transport = _RecordingTransport(ok_handler)
    async with PinnedAsyncClient(transport=transport, resolver=fake_ip_resolver) as strict_cli:
        with pytest.raises(SSRFBlockedError):
            await strict_cli.request("POST", "https://api.openai.com/webhook")
    assert transport.recorded == []

    # Opt-in allow_fake_ip=True allows HTTPS DNS hostname -> 198.18.0.6 with original Host & SNI
    ips = await resolve_public_ips(
        "api.openai.com", 443, resolver=fake_ip_resolver, allow_fake_ip=True
    )
    assert ips == ["198.18.0.6"]

    async with PinnedAsyncClient(
        transport=transport, resolver=fake_ip_resolver, allow_fake_ip=True
    ) as fake_cli:
        resp = await fake_cli.request("POST", "https://api.openai.com/webhook")
        assert resp.status_code == 200
        assert resp.pinned_ip == "198.18.0.6"
        assert len(transport.recorded) == 1

        # Plain HTTP MUST remain blocked even when allow_fake_ip=True (no TLS SNI cert verification!)
        with pytest.raises(SSRFBlockedError):
            await fake_cli.request("GET", "http://api.openai.com/webhook")

        # Raw Fake-IP literals, obfuscated forms, and wildcard DNS MUST remain 100% blocked!
        for blocked_url in (
            "https://198.18.0.6/webhook",
            "https://3323068422/webhook",
            "https://0xc6120006/webhook",
            "https://198-18-0-6.sslip.io/webhook",
            "https://198.18.0.6.nip.io/webhook",
            "https://127.0.0.1/webhook",
            "https://192.168.1.10/webhook",
            "https://169.254.169.254/latest/meta-data/",
        ):
            with pytest.raises(SSRFBlockedError):
                await fake_cli.request("POST", blocked_url)

    # DNS resolving to private/LAN/metadata/loopback/IPv6-private (or mixed) MUST remain 100% blocked
    for bad_ips in (
        ["127.0.0.1"],
        ["192.168.1.10"],
        ["169.254.169.254"],
        ["10.0.0.1"],
        ["172.16.0.1"],
        ["::1"],
        ["fc00::1"],
        ["fe80::1"],
        ["198.18.0.6", "127.0.0.1"],
        ["198.18.0.6", "192.168.1.10"],
    ):
        async def bad_resolver(_host: str, _port: int, _ips: list[str] = bad_ips) -> list[str]:
            return _ips

        with pytest.raises(SSRFBlockedError):
            await resolve_public_ips(
                "api.openai.com", 443, resolver=bad_resolver, allow_fake_ip=True
            )
        async with PinnedAsyncClient(
            transport=transport, resolver=bad_resolver, allow_fake_ip=True
        ) as cli:
            with pytest.raises(SSRFBlockedError):
                await cli.request("POST", "https://api.openai.com/webhook")
