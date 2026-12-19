"""Bilibili native official QR login, pure-Python inline SVG QR generator, and cookie refresh.

Zero browser RAM (SPEC §3.2):
- Calls official ``/x/passport-login/web/qrcode/generate`` and ``/qrcode/poll``.
- Renders a real ISO/IEC 18004 QR Code (Byte mode, EC Level L, Versions 1–10) directly
  to inline SVG in pure Python with zero external dependencies and 0 MB browser memory.
- Provides official ``refresh_token`` expiry check (``/x/passport-login/web/cookie/info``)
  and RSA-OAEP ``CorrespondPath`` cookie refresh helpers.
"""

from __future__ import annotations

import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal
from xml.sax.saxutils import escape

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

PASSPORT_BASE: Final[str] = "https://passport.bilibili.com"
BILIBILI_WEB_BASE: Final[str] = "https://www.bilibili.com"

PASSPORT_HEADERS: Final[dict[str, str]] = {
    "Referer": "https://www.bilibili.com/",
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
}

#: Bilibili's documented web cookie-refresh RSA public key (used for CorrespondPath).
BILIBILI_CORRESPOND_PUBLIC_KEY_PEM: Final[str] = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDLgd2OAkcGVtoE3ThUREbio0Eg\n"
    "Uc/prcajMKXvkCKFCWhJYJcLkcM2DKKcSeFpD/j6Boy538YXnR6VhcuUJOhH2x71\n"
    "nzPjfdTcqMz7djHum0qSZA0AyCBDABUqCrfNgCiJ00Ra7GmRj+YCK1NJEuewlb40\n"
    "JNrRuoEUXpabUzGB8QIDAQAB\n"
    "-----END PUBLIC KEY-----\n"
)

_REFRESH_CSRF_RE: Final[re.Pattern[str]] = re.compile(r'<div id="1-name">([^<]+)</div>')

PollStatus = Literal["pending", "scanned", "expired", "success", "error"]


class BilibiliQRError(Exception):
    """Raised when Bilibili QR generation, polling, or cookie refresh fails."""


@dataclass(frozen=True, slots=True)
class BilibiliQRChallenge:
    """Generated Bilibili official QR login challenge with inline SVG."""

    qrcode_key: str
    qr_url: str
    svg: str
    created_at: float


@dataclass(frozen=True, slots=True)
class BilibiliQRPollResult:
    """Result of polling ``/x/passport-login/web/qrcode/poll``."""

    status: PollStatus
    code: int
    message: str
    refresh_token: str = ""
    cookies: dict[str, str] | None = None


@dataclass(frozen=True, slots=True)
class CookieRefreshCheck:
    """Result of ``/x/passport-login/web/cookie/info``."""

    needs_refresh: bool
    timestamp_ms: int | None
    logged_in: bool
    message: str = ""


# ---------------------------------------------------------------------------
# Pure-Python ISO/IEC 18004 QR Code encoder (Versions 1..10, EC Level L) -> SVG
# ---------------------------------------------------------------------------

# (version, total_codewords, ec_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw, rem_bits)
_QR_L_SPEC: Final[tuple[tuple[int, int, int, int, int, int, int, int], ...]] = (
    (1, 26, 7, 1, 19, 0, 0, 0),
    (2, 44, 10, 1, 34, 0, 0, 7),
    (3, 70, 15, 1, 55, 0, 0, 7),
    (4, 100, 20, 1, 80, 0, 0, 7),
    (5, 134, 26, 1, 108, 0, 0, 7),
    (6, 172, 18, 2, 68, 0, 0, 7),
    (7, 196, 20, 2, 78, 0, 0, 0),
    (8, 242, 24, 2, 97, 0, 0, 0),
    (9, 292, 30, 2, 116, 0, 0, 0),
    (10, 346, 18, 2, 68, 2, 69, 0),
)

_ALIGNMENT_COORDS: Final[dict[int, tuple[int, ...]]] = {
    1: (),
    2: (6, 18),
    3: (6, 22),
    4: (6, 26),
    5: (6, 30),
    6: (6, 34),
    7: (6, 22, 38),
    8: (6, 24, 42),
    9: (6, 26, 46),
    10: (6, 28, 50),
}

_VERSION_INFO_BITS: Final[dict[int, int]] = {
    7: 0x07C94,
    8: 0x085BC,
    9: 0x09A99,
    10: 0x0A4D3,
}


def _build_gf256() -> tuple[list[int], list[int]]:
    exp = [0] * 512
    log = [0] * 256
    val = 1
    for i in range(255):
        exp[i] = val
        log[val] = i
        val <<= 1
        if val & 0x100:
            val ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_GF_EXP, _GF_LOG = _build_gf256()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        factor = [1, _GF_EXP[i]]
        next_poly = [0] * (len(poly) + 1)
        for j, coeff in enumerate(poly):
            next_poly[j] ^= _gf_mul(coeff, factor[0])
            next_poly[j + 1] ^= _gf_mul(coeff, factor[1])
        poly = next_poly
    return poly


def _rs_remainder(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator(ec_len)
    rem = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = rem[i]
        if coef != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], coef)
    return rem[len(data) :]


def _format_info_bits(mask_id: int) -> int:
    # EC Level L = 0b01
    data = (0b01 << 3) | (mask_id & 0x7)
    rem = data << 10
    for shift in range(4, -1, -1):
        if rem & (1 << (shift + 10)):
            rem ^= 0x537 << shift
    return ((data << 10) | rem) ^ 0x5412


def _select_qr_version(byte_len: int) -> tuple[int, int, int, int, int, int, int, int]:
    for spec in _QR_L_SPEC:
        version, _, _, g1_n, g1_d, g2_n, g2_d, _ = spec
        total_data_cw = g1_n * g1_d + g2_n * g2_d
        count_bits = 8 if version <= 9 else 16
        capacity_bytes = (total_data_cw * 8 - 4 - count_bits) // 8
        if byte_len <= capacity_bytes:
            return spec
    raise ValueError(f"QR payload too large ({byte_len} bytes; max 271 bytes supported)")


def encode_qr_matrix(data: str) -> list[list[bool]]:
    """Encode ``data`` into a standard QR Code boolean matrix (True=dark, False=light)."""
    payload = data.encode("utf-8")
    spec = _select_qr_version(len(payload))
    version, _, ec_per_block, g1_n, g1_d, g2_n, g2_d, rem_bits = spec
    total_data_cw = g1_n * g1_d + g2_n * g2_d
    count_bits = 8 if version <= 9 else 16

    # 1. Bit stream: Byte mode (0100) + length + payload + terminator + padding
    bits: list[int] = [0, 1, 0, 0]
    for shift in range(count_bits - 1, -1, -1):
        bits.append((len(payload) >> shift) & 1)
    for byte in payload:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)

    max_data_bits = total_data_cw * 8
    term_len = min(4, max_data_bits - len(bits))
    bits.extend([0] * term_len)
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw: list[int] = []
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i : i + 8]:
            val = (val << 1) | b
        data_cw.append(val)

    pad_cycle = (0xEC, 0x11)
    pad_idx = 0
    while len(data_cw) < total_data_cw:
        data_cw.append(pad_cycle[pad_idx & 1])
        pad_idx += 1

    # 2. Split into RS blocks & interleave
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for count, size in ((g1_n, g1_d), (g2_n, g2_d)):
        for _ in range(count):
            block = data_cw[offset : offset + size]
            offset += size
            data_blocks.append(block)
            ec_blocks.append(_rs_remainder(block, ec_per_block))

    final_cw: list[int] = []
    max_block_len = max(len(b) for b in data_blocks)
    for i in range(max_block_len):
        for block in data_blocks:
            if i < len(block):
                final_cw.append(block[i])
    for i in range(ec_per_block):
        for ec in ec_blocks:
            final_cw.append(ec[i])

    final_bits: list[int] = []
    for cw in final_cw:
        for shift in range(7, -1, -1):
            final_bits.append((cw >> shift) & 1)
    final_bits.extend([0] * rem_bits)

    # 3. Construct matrix & function patterns
    size = version * 4 + 17
    matrix: list[list[bool]] = [[False] * size for _ in range(size)]
    is_func: list[list[bool]] = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, dark: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            matrix[r][c] = dark
            is_func[r][c] = True

    def draw_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                on_border = dr in (0, 6) or dc in (0, 6)
                in_core = 2 <= dr <= 4 and 2 <= dc <= 4
                set_func(r, c, in_outer and (on_border or in_core))

    draw_finder(0, 0)
    draw_finder(0, size - 7)
    draw_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        dark = (i % 2) == 0
        set_func(6, i, dark)
        set_func(i, 6, dark)

    # Alignment patterns
    coords = _ALIGNMENT_COORDS[version]
    for r_center in coords:
        for c_center in coords:
            if is_func[r_center][c_center]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    set_func(r_center + dr, c_center + dc, dark)

    # Dark module & reserve format info
    set_func(size - 8, 8, True)
    for i in range(9):
        if i != 6:
            is_func[8][i] = True
            is_func[i][8] = True
    for i in range(size - 8, size):
        is_func[8][i] = True
        is_func[i][8] = True

    # Version info for V >= 7
    if version >= 7:
        vbits = _VERSION_INFO_BITS[version]
        for i in range(18):
            bit = bool((vbits >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    # 4. Place data bits (2-column zigzag right-to-left)
    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[row][c]:
                    val = bool(final_bits[bit_idx]) if bit_idx < len(final_bits) else False
                    matrix[row][c] = val
                    bit_idx += 1
        upward = not upward
        col -= 2

    # 5. Evaluate standard masks (0..7) and pick lowest penalty
    def mask_cond(mask_id: int, r: int, c: int) -> bool:
        if mask_id == 0:
            return (r + c) % 2 == 0
        if mask_id == 1:
            return r % 2 == 0
        if mask_id == 2:
            return c % 3 == 0
        if mask_id == 3:
            return (r + c) % 3 == 0
        if mask_id == 4:
            return ((r // 2) + (c // 3)) % 2 == 0
        if mask_id == 5:
            return ((r * c) % 2 + (r * c) % 3) == 0
        if mask_id == 6:
            return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0

    def apply_format(grid: list[list[bool]], mask_id: int) -> None:
        fbits = _format_info_bits(mask_id)
        for i in range(6):
            bit = bool((fbits >> (14 - i)) & 1)
            grid[8][i] = bit
            grid[size - 1 - i][8] = bit
        grid[8][7] = bool((fbits >> 8) & 1)
        grid[8][8] = bool((fbits >> 7) & 1)
        grid[7][8] = bool((fbits >> 6) & 1)
        for i in range(6):
            bit = bool((fbits >> (5 - i)) & 1)
            grid[5 - i][8] = bit
        for i in range(8):
            bit = bool((fbits >> (7 - i)) & 1)
            grid[8][size - 8 + i] = bit
        grid[size - 7][8] = bool((fbits >> 8) & 1)

    def penalty(grid: list[list[bool]]) -> int:
        score = 0
        # Rule 1: adjacent modules in row/col
        for line in grid:
            run = 1
            for i in range(1, size):
                if line[i] == line[i - 1]:
                    run += 1
                    if run == 5:
                        score += 3
                    elif run > 5:
                        score += 1
                else:
                    run = 1
        for c in range(size):
            run = 1
            for r in range(1, size):
                if grid[r][c] == grid[r - 1][c]:
                    run += 1
                    if run == 5:
                        score += 3
                    elif run > 5:
                        score += 1
                else:
                    run = 1
        # Rule 2: 2x2 blocks
        for r in range(size - 1):
            for c in range(size - 1):
                v = grid[r][c]
                if v == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]:
                    score += 3
        # Rule 4: dark/light balance
        dark_count = sum(1 for row in grid for cell in row if cell)
        percent = (dark_count * 100) // (size * size)
        score += (abs(percent - 50) // 5) * 10
        return score

    best_grid: list[list[bool]] | None = None
    best_score = 10**9
    for mask_id in range(8):
        cand = [
            [
                (not matrix[r][c]) if (not is_func[r][c] and mask_cond(mask_id, r, c)) else matrix[r][c]
                for c in range(size)
            ]
            for r in range(size)
        ]
        apply_format(cand, mask_id)
        sc = penalty(cand)
        if sc < best_score:
            best_score = sc
            best_grid = cand

    assert best_grid is not None
    return best_grid


def render_qr_svg(data: str, *, scale: int = 6, border: int = 4) -> str:
    """Render ``data`` as a crisp, self-contained inline SVG QR code (0 browser RAM)."""
    matrix = encode_qr_matrix(data)
    modules = len(matrix)
    total = modules + border * 2
    px = total * scale

    path_parts: list[str] = []
    for r, row in enumerate(matrix):
        y = r + border
        c = 0
        while c < modules:
            if row[c]:
                start = c
                while c < modules and row[c]:
                    c += 1
                run = c - start
                path_parts.append(f"M{start + border} {y}h{run}v1h-{run}z")
            else:
                c += 1

    path_d = "".join(path_parts)
    title_escaped = escape(f"QR Code ({len(data)} chars)")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'width="{px}" height="{px}" role="img" aria-label="{title_escaped}" '
        f'shape-rendering="crispEdges">'
        f'<rect width="100%" height="100%" fill="#ffffff"/>'
        f'<path d="{path_d}" fill="#111111"/>'
        f"</svg>"
    )


# ---------------------------------------------------------------------------
# Bilibili passport QR login & cookie refresh helpers
# ---------------------------------------------------------------------------


def parse_qr_generate_response(payload: Mapping[str, Any]) -> BilibiliQRChallenge:
    """Pure parser for ``/x/passport-login/web/qrcode/generate``."""
    code = payload.get("code")
    if code != 0:
        raise BilibiliQRError(
            f"Failed to generate Bilibili QR code (code={code}): {payload.get('message', '')}"
        )
    data = payload.get("data")
    if not isinstance(data, Mapping):
        raise BilibiliQRError("Bilibili QR generate response missing data")
    qrcode_key = str(data.get("qrcode_key") or "").strip()
    qr_url = str(data.get("url") or "").strip()
    if not qrcode_key or not qr_url:
        raise BilibiliQRError("Bilibili QR generate response missing qrcode_key or url")
    return BilibiliQRChallenge(
        qrcode_key=qrcode_key,
        qr_url=qr_url,
        svg=render_qr_svg(qr_url),
        created_at=time.time(),
    )


def parse_qr_poll_response(
    payload: Mapping[str, Any],
    *,
    cookies: Mapping[str, str] | None = None,
) -> BilibiliQRPollResult:
    """Pure parser for ``/x/passport-login/web/qrcode/poll``."""
    top_code = payload.get("code")
    if top_code != 0:
        return BilibiliQRPollResult(
            status="error",
            code=int(top_code) if isinstance(top_code, int) else -1,
            message=str(payload.get("message") or "Upstream error"),
        )
    data = payload.get("data")
    if not isinstance(data, Mapping):
        return BilibiliQRPollResult(status="error", code=-1, message="Missing data object")

    inner_code = int(data.get("code", -1))
    message = str(data.get("message") or "")
    if inner_code == 0:
        return BilibiliQRPollResult(
            status="success",
            code=0,
            message=message or "登录成功",
            refresh_token=str(data.get("refresh_token") or ""),
            cookies=dict(cookies or {}),
        )
    if inner_code == 86101:
        return BilibiliQRPollResult(status="pending", code=inner_code, message=message or "等待扫码")
    if inner_code == 86090:
        return BilibiliQRPollResult(
            status="scanned", code=inner_code, message=message or "已扫码，请在手机端确认登录"
        )
    if inner_code == 86038:
        return BilibiliQRPollResult(status="expired", code=inner_code, message=message or "二维码已失效")
    return BilibiliQRPollResult(status="error", code=inner_code, message=message or f"未知状态 {inner_code}")


async def generate_bilibili_qr(
    *,
    http_client: httpx.AsyncClient | None = None,
) -> BilibiliQRChallenge:
    """Request a fresh official Bilibili QR login challenge."""
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=15.0)
    try:
        resp = await client.get(
            f"{PASSPORT_BASE}/x/passport-login/web/qrcode/generate",
            headers=PASSPORT_HEADERS,
        )
        resp.raise_for_status()
        return parse_qr_generate_response(resp.json())
    finally:
        if own_client:
            await client.aclose()


async def poll_bilibili_qr(
    qrcode_key: str,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> BilibiliQRPollResult:
    """Poll Bilibili official QR status and capture cookies + ``refresh_token`` on success."""
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=15.0)
    try:
        resp = await client.get(
            f"{PASSPORT_BASE}/x/passport-login/web/qrcode/poll",
            params={"qrcode_key": qrcode_key},
            headers=PASSPORT_HEADERS,
        )
        resp.raise_for_status()
        cookie_map = {str(k): str(v) for k, v in resp.cookies.items()}
        # Also pick up any cookies accumulated in client jar
        for k, v in client.cookies.items():
            cookie_map.setdefault(str(k), str(v))
        return parse_qr_poll_response(resp.json(), cookies=cookie_map)
    finally:
        if own_client:
            await client.aclose()


def compute_correspond_path(
    timestamp_ms: int,
    *,
    public_key_pem: str = BILIBILI_CORRESPOND_PUBLIC_KEY_PEM,
) -> str:
    """Compute Bilibili's RSA-OAEP(SHA-256) ``CorrespondPath`` hex string for cookie refresh."""
    loaded = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
    if not isinstance(loaded, RSAPublicKey):
        raise BilibiliQRError("Expected an RSA public key for Bilibili CorrespondPath")
    ciphertext = loaded.encrypt(
        f"refresh_{timestamp_ms}".encode("ascii"),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return ciphertext.hex()


def parse_refresh_csrf_html(html_text: str) -> str:
    """Extract ``refresh_csrf`` token from ``https://www.bilibili.com/correspond/1/<path>``."""
    match = _REFRESH_CSRF_RE.search(html_text)
    if not match:
        raise BilibiliQRError("Could not extract refresh_csrf from Bilibili correspond page")
    return match.group(1).strip()


async def check_cookie_refresh_needed(
    cookies: Mapping[str, str],
    *,
    http_client: httpx.AsyncClient | None = None,
) -> CookieRefreshCheck:
    """Check ``/x/passport-login/web/cookie/info`` to see if cookies require renewal."""
    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=15.0)
    try:
        resp = await client.get(
            f"{PASSPORT_BASE}/x/passport-login/web/cookie/info",
            headers=PASSPORT_HEADERS,
            cookies=dict(cookies),
        )
        resp.raise_for_status()
        payload = resp.json()
    finally:
        if own_client:
            await client.aclose()

    code = payload.get("code")
    if code == -101:
        return CookieRefreshCheck(
            needs_refresh=False,
            timestamp_ms=None,
            logged_in=False,
            message="Bilibili 会话已失效（-101），请重新扫码登录。",
        )
    if code != 0 or not isinstance(payload.get("data"), Mapping):
        raise BilibiliQRError(f"Unexpected cookie/info response: {payload}")
    data = payload["data"]
    ts = data.get("timestamp")
    return CookieRefreshCheck(
        needs_refresh=bool(data.get("refresh")),
        timestamp_ms=int(ts) if isinstance(ts, (int, float)) else None,
        logged_in=True,
        message=str(payload.get("message") or ""),
    )


async def refresh_bilibili_cookies(
    *,
    cookies: Mapping[str, str],
    refresh_token: str,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Perform Bilibili's official web cookie refresh and confirm old token revocation."""
    if not refresh_token:
        raise BilibiliQRError("Missing refresh_token; re-scan QR via `let-dot-watch login bilibili`.")

    own_client = http_client is None
    client = http_client or httpx.AsyncClient(timeout=20.0)
    try:
        check = await check_cookie_refresh_needed(cookies, http_client=client)
        if not check.logged_in:
            raise BilibiliQRError(check.message or "Bilibili cookie expired")
        if not check.needs_refresh:
            return {
                "cookies": dict(cookies),
                "refresh_token": refresh_token,
                "refreshed": False,
                "checked_at": int(time.time()),
            }

        ts_ms = check.timestamp_ms or int(time.time() * 1000)
        corr = compute_correspond_path(ts_ms)
        corr_resp = await client.get(
            f"{BILIBILI_WEB_BASE}/correspond/1/{corr}",
            headers=PASSPORT_HEADERS,
            cookies=dict(cookies),
        )
        corr_resp.raise_for_status()
        refresh_csrf = parse_refresh_csrf_html(corr_resp.text)

        csrf = cookies.get("bili_jct", "")
        if not csrf:
            raise BilibiliQRError("Missing bili_jct CSRF cookie required for refresh")

        refresh_resp = await client.post(
            f"{PASSPORT_BASE}/x/passport-login/web/cookie/refresh",
            data={
                "csrf": csrf,
                "refresh_csrf": refresh_csrf,
                "source": "main_web",
                "refresh_token": refresh_token,
            },
            headers=PASSPORT_HEADERS,
            cookies=dict(cookies),
        )
        refresh_resp.raise_for_status()
        r_payload = refresh_resp.json()
        if r_payload.get("code") != 0:
            raise BilibiliQRError(
                f"Bilibili cookie refresh failed (code={r_payload.get('code')}): {r_payload.get('message')}"
            )
        new_refresh_token = str(r_payload.get("data", {}).get("refresh_token") or "")
        new_cookies = dict(cookies)
        for k, v in refresh_resp.cookies.items():
            new_cookies[str(k)] = str(v)

        new_csrf = new_cookies.get("bili_jct", csrf)
        confirm_resp = await client.post(
            f"{PASSPORT_BASE}/x/passport-login/web/confirm/refresh",
            data={"csrf": new_csrf, "refresh_token": refresh_token},
            headers=PASSPORT_HEADERS,
            cookies=new_cookies,
        )
        confirm_resp.raise_for_status()
        return {
            "cookies": new_cookies,
            "refresh_token": new_refresh_token or refresh_token,
            "refreshed": True,
            "refreshed_at": int(time.time()),
        }
    finally:
        if own_client:
            await client.aclose()


__all__ = [
    "BILIBILI_CORRESPOND_PUBLIC_KEY_PEM",
    "PASSPORT_BASE",
    "BilibiliQRChallenge",
    "BilibiliQRError",
    "BilibiliQRPollResult",
    "CookieRefreshCheck",
    "check_cookie_refresh_needed",
    "compute_correspond_path",
    "encode_qr_matrix",
    "generate_bilibili_qr",
    "parse_qr_generate_response",
    "parse_qr_poll_response",
    "parse_refresh_csrf_html",
    "poll_bilibili_qr",
    "refresh_bilibili_cookies",
    "render_qr_svg",
]
