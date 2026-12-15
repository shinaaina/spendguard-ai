"""Shared pytest fixtures isolating SQLite state, tracing, and memory per test."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

import app.data.store as store_module
import app.memory.consolidator as consolidator_module
from app.data.seed import seed_database
from app.data.store import TelemetryStore
from app.memory.consolidator import AsyncIncidentMemoryConsolidator
from app.observability.tracing import SpendGuardTracingManager


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Path]]:
    """Provide isolated SQLite telemetry, session, and memory DBs in `tmp_path`."""
    telemetry_db = tmp_path / "test_telemetry.db"
    memory_db = tmp_path / "test_memory.db"
    session_db = tmp_path / "test_sessions.db"

    monkeypatch.setenv("SPENDGUARD_DATA_DB_PATH", str(telemetry_db))
    monkeypatch.setenv("SPENDGUARD_MEMORY_DB_PATH", str(memory_db))
    monkeypatch.setenv("SPENDGUARD_SESSION_DB_URL", f"sqlite+aiosqlite:///{session_db}")

    seed_database(telemetry_db)
    test_store = TelemetryStore(db_path=telemetry_db)
    test_consolidator = AsyncIncidentMemoryConsolidator(db_path=memory_db)

    prev_store = store_module._default_store
    prev_consolidator = consolidator_module._default_consolidator
    store_module._default_store = test_store
    consolidator_module._default_consolidator = test_consolidator

    try:
        yield {
            "tmp_path": tmp_path,
            "telemetry_db": telemetry_db,
            "memory_db": memory_db,
            "session_db": session_db,
        }
    finally:
        store_module._default_store = prev_store
        consolidator_module._default_consolidator = prev_consolidator


@pytest.fixture()
def fresh_tracing_manager() -> SpendGuardTracingManager:
    """Return a clean SpendGuardTracingManager backed by InMemorySpanExporter."""
    return SpendGuardTracingManager(service_name="spendguard-pytest", exporter_mode="memory")
