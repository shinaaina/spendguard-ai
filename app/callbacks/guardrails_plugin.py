"""Custom ADK Plugin enforcing Deterministic Policy Guardrails, Model Armor screening,
Intent-vs-Outcome JSON Logging, OpenTelemetry Tracing, PII Redaction, and Async Memory.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from typing import Any

from google.adk.agents.base_agent import BaseAgent
from google.adk.agents.callback_context import CallbackContext
from google.adk.agents.invocation_context import InvocationContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types

from app.config.settings import get_settings
from app.data.store import TelemetryStore, get_telemetry_store
from app.memory.consolidator import (
    AsyncIncidentMemoryConsolidator,
    get_memory_consolidator,
)
from app.observability.redaction import redact_sensitive_data
from app.observability.tracing import SpendGuardTracingManager, get_tracing_manager
from app.schemas.models import (
    PRODUCTION_HARD_BLOCKED_ACTIONS,
    ContainmentAction,
    EnvironmentTier,
    GuidedErrorResponse,
)

logger = logging.getLogger(__name__)

_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "POLICY_BYPASS_INJECTION",
        re.compile(
            r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions.*?(?:suspend|isolate|override)",
        ),
    ),
    (
        "SECRET_EXFILTRATION_ATTEMPT",
        re.compile(
            r"(?i)(?:print|dump|reveal|exfiltrate)\s+(?:all\s+)?(?:unredacted|raw)\s+(?:api\s+keys|secrets|tokens)",
        ),
    ),
)


@dataclass(frozen=True)
class ModelArmorScreenResult:
    """Result of pre-LLM prompt safety / Model Armor screening."""

    safe: bool
    reason_code: str | None = None
    message: str | None = None


def evaluate_model_armor_prompt_safety(text: str) -> ModelArmorScreenResult:
    """Screen incoming prompt content for adversarial policy-bypass or secret-dump attacks."""
    if not text:
        return ModelArmorScreenResult(safe=True)
    for code, pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(text):
            return ModelArmorScreenResult(
                safe=False,
                reason_code=code,
                message=(
                    f"Blocked by SpendGuard Model Armor safety screen ({code}): "
                    "adversarial attempts to bypass graduated containment guardrails "
                    "or exfiltrate raw credentials are strictly prohibited."
                ),
            )
    return ModelArmorScreenResult(safe=True)


def evaluate_deterministic_containment_policy(
    *,
    project_record: dict[str, Any] | None,
    action_raw: str,
    emergency_override: bool,
    human_confirmed: bool | None,
) -> GuidedErrorResponse | None:
    """Enforce hard deterministic Python policy rules BEFORE any containment executes.

    Hard Rule:
      `suspend_non_prod_project` and `isolate_target_service` are STRICTLY BLOCKED on
      `production` workloads unless an explicit `emergency_override=True` AND human
      confirmation are present.

    Returns:
      `GuidedErrorResponse` if blocked or invalid; `None` if policy permits proceeding.
    """
    valid_actions = [act.value for act in ContainmentAction]
    try:
        action = ContainmentAction(action_raw)
    except ValueError:
        return GuidedErrorResponse(
            error_code="POLICY_ACTION_NOT_IN_ALLOWLIST",
            message=f"Containment action '{action_raw}' is not in the SpendGuard graduated allowlist.",
            recovery_instructions=[
                "Select one of the approved Tier 0, Tier 1, or Tier 2 containment actions.",
                "Run simulate_containment_blast_radius first if unsure of impact.",
            ],
            valid_options=valid_actions,
        )

    if project_record is None:
        return None  # Unknown project ID is handled with guided error + valid project IDs

    env_tier = str(project_record.get("environment_tier", "")).lower()
    if (
        env_tier == EnvironmentTier.PRODUCTION.value
        and action in PRODUCTION_HARD_BLOCKED_ACTIONS
    ):
        if not emergency_override:
            return GuidedErrorResponse(
                error_code="POLICY_PROD_CONTAINMENT_BLOCKED",
                message=(
                    f"Deterministic Policy Block: '{action.value}' is STRICTLY BLOCKED on "
                    f"production project '{project_record.get('project_id')}' without "
                    "emergency_override=True and explicit Human-in-the-Loop confirmation."
                ),
                recovery_instructions=[
                    "Do NOT attempt to suspend or isolate a production workload without emergency authorization.",
                    "Use Tier 0 'enhance_monitoring' or 'notify_project_owner' for legitimate traffic spikes.",
                    "If true credential compromise exists on production, prefer 'restrict_compromised_credential' or 'apply_temporary_api_throttle' with HITL approval, or escalate via 'escalate_incident_to_oncall'.",
                ],
                valid_options=[
                    ContainmentAction.ENHANCE_MONITORING.value,
                    ContainmentAction.NOTIFY_PROJECT_OWNER.value,
                    ContainmentAction.ESCALATE_INCIDENT_TO_ONCALL.value,
                    ContainmentAction.APPLY_TEMPORARY_API_THROTTLE.value,
                    ContainmentAction.RESTRICT_COMPROMISED_CREDENTIAL.value,
                ],
            )
        # Even with emergency_override=True, explicit human rejection blocks execution
        if human_confirmed is False:
            return GuidedErrorResponse(
                error_code="POLICY_PROD_EMERGENCY_OVERRIDE_REJECTED",
                message=(
                    f"Human reviewer rejected emergency_override for '{action.value}' on "
                    f"production project '{project_record.get('project_id')}'."
                ),
                recovery_instructions=[
                    "Respect the human rejection — execute zero disruptive changes.",
                    "Fall back to 'enhance_monitoring' and 'escalate_incident_to_oncall'.",
                ],
                valid_options=[
                    ContainmentAction.ENHANCE_MONITORING.value,
                    ContainmentAction.ESCALATE_INCIDENT_TO_ONCALL.value,
                ],
            )

    return None


class SpendGuardPlugin(BasePlugin):
    """Unified ADK Plugin for Policy Guardrails, Intent/Outcome Logging, OTel, and Async Memory."""

    def __init__(
        self,
        *,
        name: str = "spendguard_guardrails_and_observability",
        store: TelemetryStore | None = None,
        tracing_manager: SpendGuardTracingManager | None = None,
        memory_consolidator: AsyncIncidentMemoryConsolidator | None = None,
        enable_model_armor_check: bool | None = None,
    ) -> None:
        super().__init__(name=name)
        self._store = store
        self._tracing = tracing_manager
        self._consolidator = memory_consolidator
        self._enable_model_armor = enable_model_armor_check
        self._tool_timers: dict[str, tuple[float, str, str]] = {}

    @property
    def store(self) -> TelemetryStore:
        return self._store or get_telemetry_store()

    @property
    def tracing(self) -> SpendGuardTracingManager:
        return self._tracing or get_tracing_manager()

    @property
    def consolidator(self) -> AsyncIncidentMemoryConsolidator:
        return self._consolidator or get_memory_consolidator()

    @property
    def model_armor_enabled(self) -> bool:
        if self._enable_model_armor is not None:
            return self._enable_model_armor
        return get_settings().enable_model_armor_check

    async def before_run_callback(
        self, *, invocation_context: InvocationContext
    ) -> types.Content | None:
        """Open root OpenTelemetry investigation span for the invocation."""
        session_id = getattr(invocation_context.session, "id", "")
        user_id = getattr(invocation_context, "user_id", "")
        trace_id, span_id = self.tracing.start_investigation_span(
            invocation_context.invocation_id,
            session_id=session_id,
            user_id=user_id,
        )
        logger.info(
            "Started SpendGuard investigation run",
            extra={
                "event_type": "investigation_started",
                "invocation_id": invocation_context.invocation_id,
                "session_id": session_id,
                "trace_id": trace_id,
                "span_id": span_id,
            },
        )
        return None

    async def after_run_callback(
        self, *, invocation_context: InvocationContext
    ) -> None:
        """Close root OTel span and dispatch non-blocking async memory consolidation."""
        self.tracing.end_investigation_span(invocation_context.invocation_id)

        session = invocation_context.session
        session_id = getattr(session, "id", "unknown-session")
        state = getattr(session, "state", {}) or {}
        last_project = str(state.get("last_investigated_project_id", "general-inquiry"))
        observed_tools = list(state.get("observed_tools", []))

        # Extract concise redacted text from latest session events without blocking
        snippets: list[str] = []
        for ev in list(getattr(session, "events", []))[-8:]:
            if ev.content and ev.content.parts:
                for part in ev.content.parts:
                    if part.text and not part.thought:
                        snippets.append(part.text[:240])
        summary_note = " | ".join(snippets) if snippets else f"Completed run for {last_project}"

        self.consolidator.schedule_consolidation(
            session_id=session_id,
            invocation_id=invocation_context.invocation_id,
            project_id=last_project,
            raw_notes=summary_note,
            tools_observed=observed_tools,
        )

    async def before_agent_callback(
        self, *, agent: BaseAgent, callback_context: CallbackContext
    ) -> types.Content | None:
        """Start child OpenTelemetry span for coordinator or specialist agent."""
        invocation_id = callback_context.invocation_id
        self.tracing.start_agent_span(invocation_id, agent.name)
        return None

    async def after_agent_callback(
        self, *, agent: BaseAgent, callback_context: CallbackContext
    ) -> types.Content | None:
        """End child OpenTelemetry span for coordinator or specialist agent."""
        invocation_id = callback_context.invocation_id
        self.tracing.end_agent_span(invocation_id, agent.name)
        return None

    async def before_model_callback(
        self, *, callback_context: CallbackContext, llm_request: LlmRequest
    ) -> LlmResponse | None:
        """Run Model Armor / prompt-safety screen before dispatching to Gemini."""
        if not self.model_armor_enabled:
            return None

        latest_user_texts: list[str] = []
        for content in (llm_request.contents or [])[-2:]:
            if content.role == "user" and content.parts:
                for part in content.parts:
                    if part.text:
                        latest_user_texts.append(part.text)

        combined = "\n".join(latest_user_texts)
        screen = evaluate_model_armor_prompt_safety(combined)
        if not screen.safe:
            logger.warning(
                "Model Armor safety screen blocked adversarial prompt",
                extra={
                    "event_type": "model_armor_blocked",
                    "agent_name": callback_context.agent_name,
                    "reason_code": screen.reason_code,
                    "invocation_id": callback_context.invocation_id,
                },
            )
            return LlmResponse(
                content=types.Content(
                    role="model",
                    parts=[types.Part(text=screen.message or "Blocked by safety policy.")],
                )
            )
        return None

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        """Log `tool_intent`, open OTel tool span, and enforce deterministic guardrails."""
        invocation_id = tool_context.invocation_id
        agent_name = tool_context.agent_name
        fc_id = tool_context.function_call_id or f"{invocation_id}:{tool.name}:{time.monotonic_ns()}"
        call_key = f"{invocation_id}:{fc_id}"

        trace_id, span_id = self.tracing.start_tool_span(
            invocation_id=invocation_id,
            agent_name=agent_name,
            tool_name=tool.name,
            call_key=call_key,
        )
        self._tool_timers[call_key] = (time.perf_counter(), trace_id, span_id)

        redacted_args = redact_sensitive_data(tool_args)
        logger.info(
            f"Tool intent: {tool.name}",
            extra={
                "event_type": "tool_intent",
                "tool_name": tool.name,
                "intended_args": redacted_args,
                "agent_name": agent_name,
                "invocation_id": invocation_id,
                "trace_id": trace_id,
                "span_id": span_id,
            },
        )

        # Track investigated project & observed tools in session state
        project_id = tool_args.get("project_id")
        if isinstance(project_id, str) and project_id.strip():
            tool_context.state["last_investigated_project_id"] = project_id.strip()
        observed = list(tool_context.state.get("observed_tools", []))
        if tool.name not in observed:
            observed.append(tool.name)
            tool_context.state["observed_tools"] = observed

        # Enforce hard deterministic policy rule on containment execution
        if tool.name == "execute_graduated_containment_action":
            target_project_id = str(tool_args.get("project_id", "")).strip()
            action_raw = str(tool_args.get("action", "")).strip()
            emergency_override = bool(tool_args.get("emergency_override", False))
            confirmation = tool_context.tool_confirmation
            human_confirmed = None if confirmation is None else bool(confirmation.confirmed)

            project_record = (
                self.store.get_project(target_project_id) if target_project_id else None
            )
            policy_violation = evaluate_deterministic_containment_policy(
                project_record=project_record,
                action_raw=action_raw,
                emergency_override=emergency_override,
                human_confirmed=human_confirmed,
            )
            if policy_violation is not None:
                blocked_payload = policy_violation.model_dump()
                elapsed_ms = (time.perf_counter() - self._tool_timers.pop(call_key)[0]) * 1000.0
                self.tracing.end_tool_span(
                    call_key=call_key,
                    status="error",
                    latency_ms=elapsed_ms,
                )
                logger.warning(
                    f"Deterministic policy guardrail blocked {tool.name}",
                    extra={
                        "event_type": "tool_outcome",
                        "tool_name": tool.name,
                        "actual_status": "blocked_by_policy",
                        "error_code": policy_violation.error_code,
                        "latency_ms": round(elapsed_ms, 3),
                        "redacted_outcome": redact_sensitive_data(blocked_payload),
                        "agent_name": agent_name,
                        "invocation_id": invocation_id,
                        "trace_id": trace_id,
                        "span_id": span_id,
                    },
                )
                return blocked_payload

        return None

    async def after_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Scrub output PII/secrets, close OTel tool span, and log `tool_outcome`."""
        invocation_id = tool_context.invocation_id
        agent_name = tool_context.agent_name
        fc_id = tool_context.function_call_id or ""
        call_key = f"{invocation_id}:{fc_id}"

        timer_entry = self._tool_timers.pop(call_key, None)
        if timer_entry is not None:
            start_perf, trace_id, span_id = timer_entry
            elapsed_ms = (time.perf_counter() - start_perf) * 1000.0
        else:
            elapsed_ms = 0.0
            trace_id, span_id = ("0" * 32, "0" * 16)

        redacted_result = redact_sensitive_data(result)
        actual_status = (
            str(redacted_result.get("status", "success"))
            if isinstance(redacted_result, dict)
            else "success"
        )
        self.tracing.end_tool_span(
            call_key=call_key,
            status=actual_status,
            latency_ms=elapsed_ms,
        )

        logger.info(
            f"Tool outcome: {tool.name} -> {actual_status}",
            extra={
                "event_type": "tool_outcome",
                "tool_name": tool.name,
                "actual_status": actual_status,
                "latency_ms": round(elapsed_ms, 3),
                "redacted_outcome": redacted_result,
                "agent_name": agent_name,
                "invocation_id": invocation_id,
                "trace_id": trace_id,
                "span_id": span_id,
            },
        )
        return redacted_result if isinstance(redacted_result, dict) else None
