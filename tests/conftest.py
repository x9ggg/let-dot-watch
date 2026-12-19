"""Shared pytest fixtures for let-dot-watch unit, property, formal, and integration tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from let_dot_watch.config import SecretStore, Settings
from let_dot_watch.db import Database


class ManualClock:
    """Deterministic controllable clock for testing leases, TTLs, and backoffs."""

    def __init__(self, initial: float = 1_700_000_000.0) -> None:
        self.now = float(initial)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now


@pytest.fixture
def manual_clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
def tmp_settings(tmp_path: Path) -> Settings:
    settings = Settings(
        data_dir=tmp_path / "data",
        enable_poller=False,
        enable_delivery=False,
        enable_asr_warmup=False,
    )
    settings.ensure_dirs()
    return settings


@pytest.fixture
def secret_store(tmp_settings: Settings) -> SecretStore:
    store = SecretStore(tmp_settings.secrets_dir)
    store.ensure_keys()
    return store


@pytest.fixture
async def db(tmp_settings: Settings, manual_clock: ManualClock) -> AsyncIterator[Database]:
    database = Database(tmp_settings.db_path, read_pool_size=2, clock=manual_clock)
    await database.init()
    try:
        yield database
    finally:
        await database.close()
