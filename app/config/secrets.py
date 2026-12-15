"""Secure secret loader using Google Cloud Secret Manager with local .env fallback.

Never hardcodes API keys, tokens, or real GCP project IDs. In cloud deployments
(`SPENDGUARD_USE_SECRET_MANAGER=true`), secrets are fetched at runtime from
Google Cloud Secret Manager (`google-cloud-secret-manager`). In local development
or test environments, values fall back cleanly to environment variables / `.env`.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from dotenv import load_dotenv

logger = logging.getLogger(__name__)


class SecretManagerProvider:
    """Retrieves secrets from Google Cloud Secret Manager with safe local fallback."""

    def __init__(
        self,
        project_id: str | None = None,
        use_secret_manager: bool | None = None,
        client: Any | None = None,
    ) -> None:
        load_dotenv(override=False)
        self.project_id = project_id or os.getenv(
            "GOOGLE_CLOUD_PROJECT", "fictional-spendguard-demo-001"
        )
        if use_secret_manager is None:
            env_flag = os.getenv("SPENDGUARD_USE_SECRET_MANAGER", "false").strip().lower()
            self.use_secret_manager = env_flag in {"1", "true", "yes"}
        else:
            self.use_secret_manager = use_secret_manager
        self._client = client
        self._cache: dict[str, str] = {}

    def _get_sm_client(self) -> Any:
        """Lazily initialize the Secret Manager Service client."""
        if self._client is None:
            from google.cloud import secretmanager

            self._client = secretmanager.SecretManagerServiceClient()
        return self._client

    def get_secret(
        self,
        secret_id: str,
        *,
        env_var: str | None = None,
        version: str = "latest",
        default: str | None = None,
    ) -> str | None:
        """Fetch a secret by ID from Secret Manager (cloud mode) or environment (local mode).

        Args:
            secret_id: Secret identifier in Google Cloud Secret Manager.
            env_var: Optional explicit environment variable name for local fallback.
            version: Secret version to access (defaults to ``"latest"``).
            default: Default fallback value if neither Secret Manager nor env var is set.

        Returns:
            Resolved secret string or ``default`` if unavailable.
        """
        cache_key = f"{self.project_id}:{secret_id}:{version}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        lookup_env_key = env_var or secret_id.upper().replace("-", "_")

        if self.use_secret_manager:
            resource_name = f"projects/{self.project_id}/secrets/{secret_id}/versions/{version}"
            try:
                client = self._get_sm_client()
                response = client.access_secret_version(request={"name": resource_name})
                payload = response.payload.data.decode("utf-8").strip()
                self._cache[cache_key] = payload
                logger.info(
                    "Resolved secret from Secret Manager",
                    extra={"event_type": "secret_loaded", "secret_id": secret_id, "source": "gcp_sm"},
                )
                return payload
            except Exception as exc:
                logger.warning(
                    "Secret Manager lookup failed; falling back to environment variable",
                    extra={
                        "event_type": "secret_fallback",
                        "secret_id": secret_id,
                        "error_type": type(exc).__name__,
                    },
                )

        env_value = os.getenv(lookup_env_key)
        if env_value is not None and env_value != "":
            self._cache[cache_key] = env_value
            return env_value

        return default


_default_provider: SecretManagerProvider | None = None


def get_secret(
    secret_id: str,
    *,
    env_var: str | None = None,
    version: str = "latest",
    default: str | None = None,
) -> str | None:
    """Module-level helper to retrieve a secret without hardcoding credentials."""
    global _default_provider
    if _default_provider is None:
        _default_provider = SecretManagerProvider()
    return _default_provider.get_secret(
        secret_id,
        env_var=env_var,
        version=version,
        default=default,
    )
