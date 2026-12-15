"""Unit tests for PII/secret redaction, Cloud DLP adapter, JSON logging, zero-print rule, and OTel spans."""

from __future__ import annotations

import ast
import io
import json
import logging
from pathlib import Path
from unittest.mock import MagicMock

from app.observability.logging import StructuredJsonFormatter, configure_json_logging
from app.observability.redaction import (
    CloudDlpAdapter,
    redact_sensitive_data,
    redact_text,
)
from app.observability.tracing import SpendGuardTracingManager


def test_pii_and_secret_redaction_covers_all_sensitive_types() -> None:
    raw_payload = {
        "notes": (
            "User jane.doe@example.org (phone +1-555-867-5309, SSN 123-45-6789) "
            "called from 203.0.113.42 using key AIzaSyFakeKeyForUnitTest1234567890 "
            "and token sk-faketokenabcdef1234567890 with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        ),
        "nested": ["admin@example.com", "198.51.100.9"],
    }
    scrubbed = redact_sensitive_data(raw_payload)
    notes = scrubbed["notes"]

    assert "jane.doe@example.org" not in notes
    assert "555-867-5309" not in notes
    assert "123-45-6789" not in notes
    assert "203.0.113.42" not in notes
    assert "AIzaSyFakeKey" not in notes
    assert "sk-faketoken" not in notes
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in notes

    assert "[REDACTED_EMAIL]" in notes
    assert "[REDACTED_PHONE]" in notes
    assert "[REDACTED_SSN]" in notes
    assert "[REDACTED_IPV4]" in notes
    assert "[REDACTED_GCP_API_KEY]" in notes
    assert "[REDACTED_API_KEY]" in notes
    assert "Bearer [REDACTED_BEARER_TOKEN]" in notes
    assert scrubbed["nested"] == ["[REDACTED_EMAIL]", "[REDACTED_IPV4]"]


def test_cloud_dlp_adapter_feature_flag_and_graceful_fallback() -> None:
    mock_dlp_client = MagicMock()
    mock_response = MagicMock()
    mock_response.item.value = "DLP_SCRUBBED_OUTPUT"
    mock_dlp_client.deidentify_content.return_value = mock_response

    enabled_adapter = CloudDlpAdapter(
        project_id="fictional-spendguard-demo-001",
        enabled=True,
        dlp_client=mock_dlp_client,
    )
    result = redact_text("Custom note", dlp_adapter=enabled_adapter)
    assert result == "DLP_SCRUBBED_OUTPUT"
    mock_dlp_client.deidentify_content.assert_called_once()

    # If Cloud DLP raises an error, regex redaction still protects sensitive values
    failing_client = MagicMock()
    failing_client.deidentify_content.side_effect = RuntimeError("DLP offline")
    resilient_adapter = CloudDlpAdapter(
        project_id="fictional-spendguard-demo-001",
        enabled=True,
        dlp_client=failing_client,
    )
    fallback_out = redact_text("Contact ops@example.org", dlp_adapter=resilient_adapter)
    assert fallback_out == "Contact [REDACTED_EMAIL]"


def test_structured_json_formatter_redacts_message_and_extras() -> None:
    buf = io.StringIO()
    test_logger = logging.getLogger("spendguard.unit.json_test")
    test_logger.handlers.clear()
    test_logger.propagate = False
    handler = logging.StreamHandler(buf)
    handler.setFormatter(StructuredJsonFormatter())
    test_logger.addHandler(handler)
    test_logger.setLevel(logging.INFO)

    configure_json_logging()
    test_logger.info(
        "Investigating alert for owner@example.org",
        extra={
            "event_type": "tool_intent",
            "leaked_token": "AIzaSyFakeInlineKey999888777666",
            "client_ip": "192.0.2.55",
        },
    )

    line = buf.getvalue().strip()
    parsed = json.loads(line)
    assert parsed["severity"] == "INFO"
    assert parsed["event_type"] == "tool_intent"
    assert parsed["message"] == "Investigating alert for [REDACTED_EMAIL]"
    assert parsed["leaked_token"] == "[REDACTED_GCP_API_KEY]"
    assert parsed["client_ip"] == "[REDACTED_IPV4]"


def test_zero_bare_print_statements_in_app_package() -> None:
    app_root = Path(__file__).resolve().parents[2] / "app"
    py_files = sorted(app_root.rglob("*.py"))
    assert len(py_files) >= 10

    offenders: list[str] = []
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in {"print", "pprint"}
            ):
                offenders.append(f"{py_file.name}:{node.lineno}")

    assert offenders == [], f"Bare print() calls found in app/: {offenders}"


def test_opentelemetry_hierarchical_parent_child_spans(
    fresh_tracing_manager: SpendGuardTracingManager,
) -> None:
    inv_id = "inv-otel-123"
    root_trace_id, root_span_id = fresh_tracing_manager.start_investigation_span(
        inv_id, session_id="sess-1", user_id="operator-1"
    )
    agent_trace_id, agent_span_id = fresh_tracing_manager.start_agent_span(
        inv_id, "financial_risk_agent"
    )
    tool_trace_id, _ = fresh_tracing_manager.start_tool_span(
        invocation_id=inv_id,
        agent_name="financial_risk_agent",
        tool_name="analyze_project_spend_velocity",
        call_key=f"{inv_id}:fc-1",
    )

    fresh_tracing_manager.end_tool_span(
        call_key=f"{inv_id}:fc-1", status="success", latency_ms=4.2
    )
    fresh_tracing_manager.end_agent_span(inv_id, "financial_risk_agent")
    fresh_tracing_manager.end_investigation_span(inv_id)

    assert root_trace_id == agent_trace_id == tool_trace_id

    spans_by_name = {s.name: s for s in fresh_tracing_manager.get_finished_spans()}
    root_span = spans_by_name["spendguard.investigation"]
    agent_span = spans_by_name["spendguard.agent.financial_risk_agent"]
    tool_span = spans_by_name["spendguard.tool.analyze_project_spend_velocity"]

    assert agent_span.parent is not None
    assert f"{agent_span.parent.span_id:016x}" == root_span_id
    assert tool_span.parent is not None
    assert f"{tool_span.parent.span_id:016x}" == agent_span_id
    assert root_span.context.trace_id == tool_span.context.trace_id
