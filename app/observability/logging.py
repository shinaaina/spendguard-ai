"""Structured JSON logging across SpendGuard AI (zero bare print statements)."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any, TextIO

from app.config.settings import get_settings
from app.observability.redaction import RedactingLogFilter, redact_sensitive_data

_STANDARD_LOG_ATTRS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)


class StructuredJsonFormatter(logging.Formatter):
    """Formats every log record as a single-line redacted JSON object."""

    def format(self, record: logging.LogRecord) -> str:
        raw_message = record.getMessage()
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "severity": record.levelname,
            "logger": record.name,
            "message": redact_sensitive_data(raw_message),
        }

        for key, value in record.__dict__.items():
            if key not in _STANDARD_LOG_ATTRS and not key.startswith("_"):
                payload[key] = redact_sensitive_data(value)

        if record.exc_info:
            payload["exception"] = redact_sensitive_data(
                self.formatException(record.exc_info)
            )

        return json.dumps(payload, default=str, sort_keys=False)


def configure_json_logging(
    *,
    level: str | int | None = None,
    stream: TextIO | None = None,
    force: bool = False,
) -> logging.Logger:
    """Configure root/application logger with StructuredJsonFormatter and PII filter."""
    resolved_level = level or get_settings().log_level
    target_stream = stream or sys.stdout

    root_logger = logging.getLogger()
    if force:
        for existing in list(root_logger.handlers):
            root_logger.removeHandler(existing)

    has_spendguard_handler = any(
        getattr(h, "_spendguard_json_handler", False) for h in root_logger.handlers
    )
    if not has_spendguard_handler:
        handler = logging.StreamHandler(target_stream)
        handler.setFormatter(StructuredJsonFormatter())
        handler.addFilter(RedactingLogFilter())
        handler._spendguard_json_handler = True  # type: ignore[attr-defined]
        root_logger.addHandler(handler)

    root_logger.setLevel(resolved_level)
    return root_logger
