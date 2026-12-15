"""Asynchronous non-blocking incident memory consolidator.

Uses `asyncio.create_task()` to extract, redact, vector-tokenize, and persist
completed investigation patterns into SQLite without blocking the user turn.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.config.settings import get_settings
from app.observability.redaction import redact_sensitive_data, redact_text

logger = logging.getLogger(__name__)


def _compute_lightweight_embedding(text: str, dims: int = 16) -> list[float]:
    """Generate a deterministic L2-normalized hashed token vector for similarity lookup."""
    vec = [0.0] * dims
    tokens = [tok.lower() for tok in text.split() if len(tok) > 2]
    if not tokens:
        return vec
    for token in tokens:
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        bucket = digest[0] % dims
        sign = 1.0 if (digest[1] % 2 == 0) else -1.0
        vec[bucket] += sign
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0:
        vec = [round(v / norm, 6) for v in vec]
    return vec


def _cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    if len(vec_a) != len(vec_b) or not vec_a:
        return 0.0
    return sum(a * b for a, b in zip(vec_a, vec_b, strict=True))


class AsyncIncidentMemoryConsolidator:
    """Persists redacted post-investigation patterns asynchronously via `asyncio.create_task`."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = db_path or get_settings().memory_db_path
        self.db_path = Path(resolved)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._pending_tasks: set[asyncio.Task[dict[str, Any]]] = set()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS consolidated_incident_memories (
                    memory_id TEXT PRIMARY KEY,
                    created_at_utc TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    invocation_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    tools_observed_json TEXT NOT NULL,
                    redacted_summary TEXT NOT NULL,
                    embedding_json TEXT NOT NULL
                )
                """
            )

    def schedule_consolidation(
        self,
        *,
        session_id: str,
        invocation_id: str,
        project_id: str,
        raw_notes: str,
        tools_observed: list[str] | None = None,
    ) -> asyncio.Task[dict[str, Any]]:
        """Fire-and-forget background memory consolidation without blocking the turn."""
        task = asyncio.create_task(
            self._consolidate_async(
                session_id=session_id,
                invocation_id=invocation_id,
                project_id=project_id,
                raw_notes=raw_notes,
                tools_observed=tools_observed or [],
            ),
            name=f"spendguard-memory-{invocation_id}",
        )
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
        return task

    async def _consolidate_async(
        self,
        *,
        session_id: str,
        invocation_id: str,
        project_id: str,
        raw_notes: str,
        tools_observed: list[str],
    ) -> dict[str, Any]:
        """Scrub PII/secrets, compute vector representation, and write off-thread."""
        redacted_summary = redact_text(raw_notes)
        redacted_project = redact_text(project_id)
        safe_tools = redact_sensitive_data(tools_observed)
        embedding = _compute_lightweight_embedding(
            f"{redacted_project} {' '.join(safe_tools)} {redacted_summary}"
        )

        memory_id = f"mem-{hashlib.sha1(f'{session_id}:{invocation_id}'.encode()).hexdigest()[:12]}"
        created_at = datetime.now(tz=UTC).isoformat()

        await asyncio.to_thread(
            self._write_record_sync,
            memory_id=memory_id,
            created_at_utc=created_at,
            session_id=session_id,
            invocation_id=invocation_id,
            project_id=redacted_project,
            tools_observed=safe_tools,
            redacted_summary=redacted_summary,
            embedding=embedding,
        )

        logger.info(
            "Consolidated investigation pattern into incident memory store",
            extra={
                "event_type": "memory_consolidated",
                "memory_id": memory_id,
                "session_id": session_id,
                "project_id": redacted_project,
            },
        )
        return {
            "memory_id": memory_id,
            "project_id": redacted_project,
            "redacted_summary": redacted_summary,
        }

    def _write_record_sync(
        self,
        *,
        memory_id: str,
        created_at_utc: str,
        session_id: str,
        invocation_id: str,
        project_id: str,
        tools_observed: list[str],
        redacted_summary: str,
        embedding: list[float],
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO consolidated_incident_memories (
                    memory_id,
                    created_at_utc,
                    session_id,
                    invocation_id,
                    project_id,
                    tools_observed_json,
                    redacted_summary,
                    embedding_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    memory_id,
                    created_at_utc,
                    session_id,
                    invocation_id,
                    project_id,
                    json.dumps(tools_observed),
                    redacted_summary,
                    json.dumps(embedding),
                ),
            )

    async def drain_pending_tasks(self) -> list[dict[str, Any]]:
        """Await any in-flight background memory consolidation tasks (useful in tests/shutdown)."""
        if not self._pending_tasks:
            return []
        tasks = list(self._pending_tasks)
        results = await asyncio.gather(*tasks, return_exceptions=False)
        return list(results)

    def search_memories(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        """Retrieve top consolidated memories ranked by cosine similarity."""
        query_vec = _compute_lightweight_embedding(redact_text(query))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM consolidated_incident_memories ORDER BY created_at_utc DESC LIMIT 100"
            ).fetchall()

        scored: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            item = dict(row)
            emb = json.loads(item.pop("embedding_json", "[]"))
            item["tools_observed"] = json.loads(item.pop("tools_observed_json", "[]"))
            score = _cosine_similarity(query_vec, emb)
            item["similarity_score"] = round(score, 4)
            scored.append((score, item))

        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [record for _, record in scored[:limit]]


_default_consolidator: AsyncIncidentMemoryConsolidator | None = None


def get_memory_consolidator(
    db_path: str | Path | None = None,
) -> AsyncIncidentMemoryConsolidator:
    """Return process-wide AsyncIncidentMemoryConsolidator (or custom instance if path passed)."""
    global _default_consolidator
    if db_path is not None:
        return AsyncIncidentMemoryConsolidator(db_path=db_path)
    if _default_consolidator is None:
        _default_consolidator = AsyncIncidentMemoryConsolidator()
    return _default_consolidator
