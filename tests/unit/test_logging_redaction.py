"""Regression: outbound HTTP request URLs (with one-time login query params) never hit INFO logs."""

from __future__ import annotations

import logging

import httpx
import pytest

from let_dot_watch.config import configure_logging


def test_httpx_request_urls_are_not_logged_at_info(caplog: pytest.LogCaptureFixture) -> None:
    configure_logging("INFO")
    secret_key = "qr-key-should-never-be-logged-0123456789"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"code": 0})

    with caplog.at_level(logging.INFO), httpx.Client(transport=httpx.MockTransport(handler)) as client:
        client.get(
            "https://passport.bilibili.com/x/passport-login/web/qrcode/poll",
            params={"qrcode_key": secret_key},
        )

    assert secret_key not in caplog.text
    assert "qrcode_key=" not in caplog.text
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING
    assert logging.getLogger("httpcore").getEffectiveLevel() >= logging.WARNING
