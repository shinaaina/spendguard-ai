"""Centralized typed configuration for SpendGuard AI."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class SpendGuardSettings(BaseSettings):
    """Application settings loaded from environment variables or `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    google_cloud_project: str = Field(
        default="fictional-spendguard-demo-001",
        alias="GOOGLE_CLOUD_PROJECT",
    )
    google_cloud_location: str = Field(
        default="us-central1",
        alias="GOOGLE_CLOUD_LOCATION",
    )

    # Strategic model routing
    coordinator_model: str = Field(
        default="gemini-2.5-pro",
        alias="SPENDGUARD_COORDINATOR_MODEL",
    )
    specialist_model: str = Field(
        default="gemini-2.5-flash",
        alias="SPENDGUARD_SPECIALIST_MODEL",
    )
    remediation_model: str = Field(
        default="gemini-2.5-pro",
        alias="SPENDGUARD_REMEDIATION_MODEL",
    )

    # Local SQLite & Session Persistence (configurable to PostgreSQL / Vertex AI)
    data_db_path: str = Field(
        default="./spendguard_telemetry.db",
        alias="SPENDGUARD_DATA_DB_PATH",
    )
    session_db_url: str = Field(
        default="sqlite+aiosqlite:///./spendguard_sessions.db",
        alias="SPENDGUARD_SESSION_DB_URL",
    )
    memory_db_path: str = Field(
        default="./spendguard_memory.db",
        alias="SPENDGUARD_MEMORY_DB_PATH",
    )

    # Security & Guardrail Feature Flags
    use_secret_manager: bool = Field(
        default=False,
        alias="SPENDGUARD_USE_SECRET_MANAGER",
    )
    enable_cloud_dlp: bool = Field(
        default=False,
        alias="SPENDGUARD_ENABLE_CLOUD_DLP",
    )
    enable_model_armor_check: bool = Field(
        default=True,
        alias="SPENDGUARD_ENABLE_MODEL_ARMOR_CHECK",
    )

    # Observability
    log_level: str = Field(
        default="INFO",
        alias="SPENDGUARD_LOG_LEVEL",
    )
    otel_service_name: str = Field(
        default="spendguard-ai",
        alias="SPENDGUARD_OTEL_SERVICE_NAME",
    )
    otel_exporter: str = Field(
        default="memory",
        alias="SPENDGUARD_OTEL_EXPORTER",
    )
    otel_exporter_otlp_endpoint: str = Field(
        default="",
        alias="OTEL_EXPORTER_OTLP_ENDPOINT",
    )

    # History Compaction
    compaction_interval: int = Field(
        default=6,
        alias="SPENDGUARD_COMPACTION_INTERVAL",
    )
    compaction_overlap_size: int = Field(
        default=2,
        alias="SPENDGUARD_COMPACTION_OVERLAP_SIZE",
    )


@lru_cache(maxsize=1)
def get_settings() -> SpendGuardSettings:
    """Return cached SpendGuardSettings instance."""
    return SpendGuardSettings()
