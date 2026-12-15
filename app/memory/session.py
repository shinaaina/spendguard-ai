"""Persistent ADK session state factory backed by DatabaseSessionService.

Defaults locally to SQLite (`sqlite+aiosqlite:///./spendguard_sessions.db`) and
supports PostgreSQL (`postgresql+asyncpg://...`) or Vertex AI Session Service
via environment configuration (`SPENDGUARD_SESSION_DB_URL`).
"""

from __future__ import annotations

import logging
from typing import Any

from google.adk.sessions import BaseSessionService, DatabaseSessionService

from app.config.settings import get_settings

logger = logging.getLogger(__name__)


def create_session_service(
    db_url: str | None = None,
    *,
    vertex_agent_engine_id: str | None = None,
    **kwargs: Any,
) -> BaseSessionService:
    """Instantiate persistent ADK session service.

    Args:
        db_url: SQLAlchemy async database URL (defaults to `SPENDGUARD_SESSION_DB_URL`).
        vertex_agent_engine_id: Optional Vertex AI Reasoning/Agent Engine resource ID
            when running managed cloud sessions.
        **kwargs: Additional engine options forwarded to `DatabaseSessionService`.

    Returns:
        Configured `BaseSessionService` (`DatabaseSessionService` or `VertexAiSessionService`).
    """
    settings = get_settings()
    if vertex_agent_engine_id:
        from google.adk.sessions import VertexAiSessionService

        logger.info(
            "Initialized VertexAiSessionService",
            extra={
                "event_type": "session_service_init",
                "backend": "vertex_ai",
                "agent_engine_id": vertex_agent_engine_id,
            },
        )
        return VertexAiSessionService(
            project=settings.google_cloud_project,
            location=settings.google_cloud_location,
            agent_engine_id=vertex_agent_engine_id,
        )

    resolved_url = db_url or settings.session_db_url
    logger.info(
        "Initialized DatabaseSessionService",
        extra={
            "event_type": "session_service_init",
            "backend": "database",
            "db_scheme": resolved_url.split(":", 1)[0],
        },
    )
    return DatabaseSessionService(db_url=resolved_url, **kwargs)
