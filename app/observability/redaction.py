"""PII and secret redaction engine with optional Google Cloud DLP adapter.

Scrubs emails, phone numbers, US SSNs, IPv4 addresses, Google API keys (`AIza...`),
secret tokens (`sk-...`), and HTTP Bearer tokens BEFORE writing to logs or
persistent incident memory.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from app.config.settings import get_settings

# Ordered regex rules: specific token formats first, then PII patterns
_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Bearer tokens
    (
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{10,}=*"),
        "Bearer [REDACTED_BEARER_TOKEN]",
    ),
    # Google Cloud / AI Studio API keys (AIza...)
    (
        re.compile(r"\bAIza[0-9A-Za-z\-_]{16,}\b"),
        "[REDACTED_GCP_API_KEY]",
    ),
    # Secret API keys (sk-...)
    (
        re.compile(r"\bsk-[0-9A-Za-z\-_]{12,}\b"),
        "[REDACTED_API_KEY]",
    ),
    # Email addresses
    (
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    # US Social Security Numbers (XXX-XX-XXXX)
    (
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
    # IPv4 addresses
    (
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
        ),
        "[REDACTED_IPV4]",
    ),
    # Phone numbers (international/US formats e.g. +1-555-234-5678, (555) 234-5678, 555-234-5678)
    (
        re.compile(
            r"(?<!\w)(?:\+\d{1,3}[\s.\-]?)?(?:\(\d{3}\)|\d{3})[\s.\-]\d{3}[\s.\-]\d{4}(?!\w)"
        ),
        "[REDACTED_PHONE]",
    ),
)


class CloudDlpAdapter:
    """Optional Google Cloud DLP de-identification adapter behind a feature flag."""

    def __init__(
        self,
        project_id: str | None = None,
        enabled: bool | None = None,
        dlp_client: Any | None = None,
    ) -> None:
        settings = get_settings()
        self.project_id = project_id or settings.google_cloud_project
        self.enabled = settings.enable_cloud_dlp if enabled is None else enabled
        self._client = dlp_client

    def _get_client(self) -> Any:
        if self._client is None:
            from google.cloud import dlp_v2

            self._client = dlp_v2.DlpServiceClient()
        return self._client

    def deidentify_text(self, text: str) -> str:
        """De-identify sensitive info types via Cloud DLP if enabled, else return input."""
        if not self.enabled or not text:
            return text

        try:
            client = self._get_client()
            parent = f"projects/{self.project_id}/locations/global"
            inspect_config = {
                "info_types": [
                    {"name": "EMAIL_ADDRESS"},
                    {"name": "PHONE_NUMBER"},
                    {"name": "US_SOCIAL_SECURITY_NUMBER"},
                    {"name": "IP_ADDRESS"},
                    {"name": "GCP_API_KEY"},
                    {"name": "AUTH_TOKEN"},
                ]
            }
            deidentify_config = {
                "info_type_transformations": {
                    "transformations": [
                        {
                            "primitive_transformation": {
                                "replace_with_info_type_config": {}
                            }
                        }
                    ]
                }
            }
            response = client.deidentify_content(
                request={
                    "parent": parent,
                    "inspect_config": inspect_config,
                    "deidentify_config": deidentify_config,
                    "item": {"value": text},
                }
            )
            return str(response.item.value)
        except Exception:
            # Never fail open: local deterministic regex redaction always runs too
            return text


_default_dlp_adapter: CloudDlpAdapter | None = None


def redact_text(text: str, *, dlp_adapter: CloudDlpAdapter | None = None) -> str:
    """Scrub PII and secrets from a string using regex rules + optional Cloud DLP."""
    if not text:
        return text

    scrubbed = text
    for pattern, replacement in _REDACTION_PATTERNS:
        scrubbed = pattern.sub(replacement, scrubbed)

    global _default_dlp_adapter
    adapter = dlp_adapter
    if adapter is None:
        if _default_dlp_adapter is None:
            _default_dlp_adapter = CloudDlpAdapter()
        adapter = _default_dlp_adapter

    if adapter.enabled:
        scrubbed = adapter.deidentify_text(scrubbed)

    return scrubbed


def redact_sensitive_data(
    value: Any, *, dlp_adapter: CloudDlpAdapter | None = None
) -> Any:
    """Recursively scrub PII and secrets across strings, dicts, lists, and tuples."""
    if isinstance(value, str):
        return redact_text(value, dlp_adapter=dlp_adapter)
    if isinstance(value, dict):
        return {
            str(k): redact_sensitive_data(v, dlp_adapter=dlp_adapter)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_sensitive_data(item, dlp_adapter=dlp_adapter) for item in value]
    if isinstance(value, tuple):
        return tuple(
            redact_sensitive_data(item, dlp_adapter=dlp_adapter) for item in value
        )
    return value


class RedactingLogFilter(logging.Filter):
    """Logging filter that scrubs `record.msg` and `record.args` in-place before emission."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if record.args:
            record.args = redact_sensitive_data(record.args)
        return True
