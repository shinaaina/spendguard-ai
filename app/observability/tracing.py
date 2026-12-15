"""OpenTelemetry distributed tracing manager for SpendGuard AI.

Links parent/child spans from root investigation -> parallel sub-agents -> tools,
supporting in-memory testing, Console export, and OTLP HTTP / Cloud Trace export.
"""

from __future__ import annotations

from typing import Any

from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, Span, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    ConsoleSpanExporter,
    SimpleSpanProcessor,
)
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Status, StatusCode

from app.config.settings import get_settings


class SpendGuardTracingManager:
    """Manages hierarchical OpenTelemetry spans across ADK runs, agents, and tools."""

    def __init__(
        self,
        *,
        service_name: str | None = None,
        exporter_mode: str | None = None,
        otlp_endpoint: str | None = None,
    ) -> None:
        settings = get_settings()
        self.service_name = service_name or settings.otel_service_name
        self.exporter_mode = (exporter_mode or settings.otel_exporter).lower()
        self.otlp_endpoint = otlp_endpoint or settings.otel_exporter_otlp_endpoint

        resource = Resource.create(
            {
                "service.name": self.service_name,
                "service.version": "0.1.0",
                "deployment.environment": "synthetic-capstone",
            }
        )
        self.provider = TracerProvider(resource=resource)
        self.memory_exporter = InMemorySpanExporter()
        self.provider.add_span_processor(SimpleSpanProcessor(self.memory_exporter))

        if self.exporter_mode == "console":
            self.provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
        elif self.exporter_mode == "otlp" or self.otlp_endpoint:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import (
                OTLPSpanExporter,
            )

            exporter_kwargs: dict[str, Any] = {}
            if self.otlp_endpoint:
                exporter_kwargs["endpoint"] = self.otlp_endpoint
            self.provider.add_span_processor(
                BatchSpanProcessor(OTLPSpanExporter(**exporter_kwargs))
            )

        self.tracer = self.provider.get_tracer("spendguard.adk.telemetry", "0.1.0")
        self._run_spans: dict[str, Span] = {}
        self._agent_spans: dict[str, Span] = {}
        self._tool_spans: dict[str, Span] = {}

    @staticmethod
    def _format_trace_ids(span: Span | None) -> tuple[str, str]:
        if span is None:
            return ("0" * 32, "0" * 16)
        ctx = span.get_span_context()
        if not ctx.is_valid:
            return ("0" * 32, "0" * 16)
        return (f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}")

    def start_investigation_span(
        self, invocation_id: str, *, session_id: str = "", user_id: str = ""
    ) -> tuple[str, str]:
        """Start root investigation span for an ADK invocation."""
        span = self.tracer.start_span(
            "spendguard.investigation",
            attributes={
                "spendguard.invocation_id": invocation_id,
                "spendguard.session_id": session_id,
                "spendguard.user_id": user_id,
            },
        )
        self._run_spans[invocation_id] = span
        return self._format_trace_ids(span)

    def end_investigation_span(self, invocation_id: str) -> None:
        """Close root investigation span."""
        span = self._run_spans.pop(invocation_id, None)
        if span is not None:
            span.set_status(Status(StatusCode.OK))
            span.end()

    def start_agent_span(
        self, invocation_id: str, agent_name: str
    ) -> tuple[str, str]:
        """Start child span for an ADK coordinator or specialist agent."""
        parent = self._run_spans.get(invocation_id)
        parent_ctx = (
            trace.set_span_in_context(parent)
            if parent is not None
            else otel_context.get_current()
        )
        span = self.tracer.start_span(
            f"spendguard.agent.{agent_name}",
            context=parent_ctx,
            attributes={
                "spendguard.invocation_id": invocation_id,
                "spendguard.agent_name": agent_name,
            },
        )
        key = f"{invocation_id}:{agent_name}"
        self._agent_spans[key] = span
        return self._format_trace_ids(span)

    def end_agent_span(self, invocation_id: str, agent_name: str) -> None:
        """End child span for an ADK agent."""
        key = f"{invocation_id}:{agent_name}"
        span = self._agent_spans.pop(key, None)
        if span is not None:
            span.set_status(Status(StatusCode.OK))
            span.end()

    def start_tool_span(
        self,
        *,
        invocation_id: str,
        agent_name: str,
        tool_name: str,
        call_key: str,
    ) -> tuple[str, str]:
        """Start grandchild span for a tool invocation linked under its calling agent."""
        parent = self._agent_spans.get(f"{invocation_id}:{agent_name}") or self._run_spans.get(
            invocation_id
        )
        parent_ctx = (
            trace.set_span_in_context(parent)
            if parent is not None
            else otel_context.get_current()
        )
        span = self.tracer.start_span(
            f"spendguard.tool.{tool_name}",
            context=parent_ctx,
            attributes={
                "spendguard.invocation_id": invocation_id,
                "spendguard.agent_name": agent_name,
                "spendguard.tool_name": tool_name,
            },
        )
        self._tool_spans[call_key] = span
        return self._format_trace_ids(span)

    def end_tool_span(
        self,
        *,
        call_key: str,
        status: str,
        latency_ms: float,
    ) -> tuple[str, str]:
        """Finish tool span and record outcome status + latency."""
        span = self._tool_spans.pop(call_key, None)
        if span is None:
            return ("0" * 32, "0" * 16)
        trace_id, span_id = self._format_trace_ids(span)
        span.set_attribute("spendguard.tool_status", status)
        span.set_attribute("spendguard.latency_ms", round(latency_ms, 3))
        if status == "error":
            span.set_status(Status(StatusCode.ERROR, "tool_returned_guided_error"))
        else:
            span.set_status(Status(StatusCode.OK))
        span.end()
        return (trace_id, span_id)

    def get_finished_spans(self) -> tuple[ReadableSpan, ...]:
        """Return captured finished spans from the in-memory exporter."""
        return self.memory_exporter.get_finished_spans()

    def clear_finished_spans(self) -> None:
        """Reset in-memory span buffer (helpful between tests)."""
        self.memory_exporter.clear()


_default_tracing_manager: SpendGuardTracingManager | None = None


def get_tracing_manager() -> SpendGuardTracingManager:
    """Return process-wide SpendGuardTracingManager singleton."""
    global _default_tracing_manager
    if _default_tracing_manager is None:
        _default_tracing_manager = SpendGuardTracingManager()
    return _default_tracing_manager
