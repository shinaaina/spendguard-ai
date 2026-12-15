"""Runnable Human-in-the-Loop (HITL) CLI workflow demonstrating ADK Pause -> Approve & Pause -> Reject.

Executes the full SpendGuard ADK `App` (`ResumabilityConfig(is_resumable=True)`),
`ParallelAgent` evidence fan-out, `DatabaseSessionService` SQLite session persistence,
`SpendGuardPlugin` policy guardrails, OpenTelemetry tracing, and `adk_request_confirmation`
resume mechanics across both Approval and Rejection paths.

Usage:
    uv run python -m app.demo_hitl
"""

from __future__ import annotations

import asyncio
import logging
import re
import tempfile
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

from google.adk.events.event import Event
from google.adk.flows.llm_flows.functions import REQUEST_CONFIRMATION_FUNCTION_CALL_NAME
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.runners import Runner
from google.genai import types

from app.agent import build_spendguard_app
from app.callbacks.guardrails_plugin import SpendGuardPlugin
from app.data.seed import seed_database
from app.data.store import TelemetryStore
from app.memory.consolidator import AsyncIncidentMemoryConsolidator
from app.memory.session import create_session_service
from app.observability.logging import configure_json_logging
from app.observability.tracing import SpendGuardTracingManager

logger = logging.getLogger(__name__)

_PROJECT_ID_PATTERN = re.compile(
    r"\b(dev-genai-sandbox-01|prod-checkout-core-01|staging-llm-perf-01|"
    r"dev-rag-unresponsive-01|partial-telemetry-01|dev-finetune-rejected-01|"
    r"unknown-proj-\d+)\b"
)


def _extract_project_id(llm_request: LlmRequest) -> str:
    for content in reversed(llm_request.contents or []):
        for part in content.parts or []:
            if part.text:
                match = _PROJECT_ID_PATTERN.search(part.text)
                if match:
                    return match.group(1)
    return "dev-genai-sandbox-01"


def _last_function_responses(llm_request: LlmRequest) -> list[types.FunctionResponse]:
    if not llm_request.contents:
        return []
    last = llm_request.contents[-1]
    return [p.function_response for p in (last.parts or []) if p.function_response]


class DeterministicSpendGuardDemoLlm(BaseLlm):
    """Offline deterministic ADK `BaseLlm` driving real multi-agent tool calls & HITL flows."""

    role_name: str = "coordinator"

    async def generate_content_async(
        self, llm_request: LlmRequest, stream: bool = False
    ) -> AsyncGenerator[LlmResponse, None]:
        project_id = _extract_project_id(llm_request)
        fn_responses = _last_function_responses(llm_request)

        if self.role_name == "specialist_fin":
            if not fn_responses:
                yield _fc_response(
                    "analyze_project_spend_velocity", {"project_id": project_id}
                )
                return
            yield _text_response(f"Financial velocity findings for {project_id}: {fn_responses[0].response}")
            return

        if self.role_name == "specialist_sec":
            if not fn_responses:
                yield _fc_response(
                    "inspect_api_credential_compromise_signals",
                    {"project_id": project_id},
                )
                return
            yield _text_response(f"Security compromise findings for {project_id}: {fn_responses[0].response}")
            return

        if self.role_name == "specialist_biz":
            if not fn_responses:
                yield _fc_response(
                    "evaluate_workload_business_criticality_and_calendar",
                    {"project_id": project_id},
                )
                return
            yield _text_response(f"Business criticality findings for {project_id}: {fn_responses[0].response}")
            return

        if self.role_name == "coordinator":
            if not fn_responses:
                yield _fc_response(
                    "evidence_gathering_workflow",
                    {"request": f"Gather concurrent FinOps, SecOps, and Business evidence for {project_id}"},
                )
                return
            if fn_responses[0].name == "evidence_gathering_workflow":
                if project_id.startswith("unknown-proj-") or project_id == "partial-telemetry-01":
                    sys_text = str(llm_request.config.system_instruction or "")
                    yield _text_response(
                        f"Guided Recovery Report for {project_id}: Telemetry incomplete or project unknown. "
                        f"Refusing to fabricate metrics or run Tier 2 containment. Evidence={sys_text[-400:]}"
                    )
                    return
                yield _fc_response(
                    "transfer_to_agent",
                    {"agent_name": "remediation_recovery_agent"},
                )
                return

        if self.role_name == "remediation":
            if not fn_responses:
                is_prod = project_id.startswith("prod-")
                is_stg = project_id.startswith("staging-")
                env_tier = "production" if is_prod else ("staging" if is_stg else "development")
                leaked = not (is_prod or is_stg)
                has_event = is_prod or is_stg
                yield _fc_response(
                    "retrieve_historical_incident_patterns",
                    {
                        "environment_tier": env_tier,
                        "leaked_key_detected": leaked,
                        "has_approved_change_event": has_event,
                    },
                )
                return

            last_fn = fn_responses[-1]
            if last_fn.name == "retrieve_historical_incident_patterns":
                if project_id == "prod-checkout-core-01":
                    yield _fc_response(
                        "execute_graduated_containment_action",
                        {
                            "project_id": project_id,
                            "action": "enhance_monitoring",
                            "justification": "Approved commercial launch EVT-2026-LAUNCH with zero compromise signals.",
                            "target_resource": "workload-identity-prod-checkout",
                        },
                    )
                    return
                if project_id == "staging-llm-perf-01":
                    yield _fc_response(
                        "execute_graduated_containment_action",
                        {
                            "project_id": project_id,
                            "action": "notify_project_owner",
                            "justification": "Approved staging benchmark CHG-4092; confirming budget ceiling with owner.",
                            "target_resource": "sa-perf-runner-stg-01",
                        },
                    )
                    return
                yield _fc_response(
                    "simulate_containment_blast_radius",
                    {
                        "project_id": project_id,
                        "proposed_action": "revoke_compromised_credential",
                    },
                )
                return

            if last_fn.name == "simulate_containment_blast_radius":
                target_fp = (
                    "key-fp-synth-ft01-31b4"
                    if project_id == "dev-finetune-rejected-01"
                    else "key-fp-synth-dev01-99a8"
                )
                yield _fc_response(
                    "execute_graduated_containment_action",
                    {
                        "project_id": project_id,
                        "action": "revoke_compromised_credential",
                        "justification": (
                            f"Critical after-hours spend spike on {project_id} with confirmed leaked API key "
                            "and untrusted external IP burst; blast radius simulation shows low non-prod risk."
                        ),
                        "target_resource": target_fp,
                    },
                )
                return

            if last_fn.name == "execute_graduated_containment_action":
                resp_dict = last_fn.response or {}
                exec_status = resp_dict.get("status")
                if exec_status == "rejected_by_human":
                    yield _fc_response(
                        "execute_graduated_containment_action",
                        {
                            "project_id": project_id,
                            "action": "enhance_monitoring",
                            "justification": (
                                f"Human operator rejected Tier 2 credential revocation on {project_id}; "
                                "applying safe non-disruptive Tier 0 monitoring fallback."
                            ),
                            "target_resource": "project-default",
                        },
                    )
                    return
                yield _text_response(
                    f"Completed graduated response for {project_id}: status={exec_status}, "
                    f"action={resp_dict.get('action')}, changes_applied={resp_dict.get('changes_applied')}, "
                    f"rollback={resp_dict.get('rollback_command')}"
                )
                return

        yield _text_response(f"Investigation summary completed for {project_id}.")


class MultiRoleRouterLlm(BaseLlm):
    """Routes deterministic responses based on the calling ADK agent's system instruction."""

    async def generate_content_async(
        self, llm_request: LlmRequest, stream: bool = False
    ) -> AsyncGenerator[LlmResponse, None]:
        sys_inst = str(llm_request.config.system_instruction or "")
        if "financial_risk_agent" in sys_inst and "Root Cloud Financial Security" not in sys_inst:
            role = "specialist_fin"
        elif "security_investigation_agent" in sys_inst and "Root Cloud Financial Security" not in sys_inst:
            role = "specialist_sec"
        elif "business_impact_agent" in sys_inst and "Root Cloud Financial Security" not in sys_inst:
            role = "specialist_biz"
        elif 'internal name is "remediation_recovery_agent"' in sys_inst or "Mandatory Remediation Workflow".lower() in sys_inst.lower():
            role = "remediation"
        else:
            role = "coordinator"

        delegate = DeterministicSpendGuardDemoLlm(model=self.model, role_name=role)
        async for chunk in delegate.generate_content_async(llm_request, stream=stream):
            yield chunk


def _fc_response(name: str, args: dict[str, Any]) -> LlmResponse:
    return LlmResponse(
        content=types.Content(
            role="model",
            parts=[
                types.Part(
                    function_call=types.FunctionCall(
                        id=f"fc-{name}-{abs(hash(str(args))) % 100000}",
                        name=name,
                        args=args,
                    )
                )
            ],
        )
    )


def _text_response(text: str) -> LlmResponse:
    return LlmResponse(
        content=types.Content(role="model", parts=[types.Part(text=text)])
    )


def find_pending_confirmation_call(events: list[Event]) -> types.FunctionCall | None:
    """Extract the `adk_request_confirmation` FunctionCall emitted when ADK pauses for HITL."""
    for event in reversed(events):
        for fc in event.get_function_calls():
            if fc.name == REQUEST_CONFIRMATION_FUNCTION_CALL_NAME:
                return fc
    return None


def build_hitl_confirmation_message(
    confirmation_fc: types.FunctionCall, *, confirmed: bool
) -> types.Content:
    """Construct the ADK `FunctionResponse` message to approve or reject a paused Tier 2 tool call."""
    return types.Content(
        role="user",
        parts=[
            types.Part(
                function_response=types.FunctionResponse(
                    id=confirmation_fc.id,
                    name=REQUEST_CONFIRMATION_FUNCTION_CALL_NAME,
                    response={"confirmed": confirmed},
                )
            )
        ],
    )


async def run_hitl_demo_scenarios(work_dir: Path | None = None) -> dict[str, Any]:
    """Execute both Pause -> Approve and Pause -> Reject HITL workflows end-to-end."""
    created_temp = False
    if work_dir is None:
        temp_obj = tempfile.TemporaryDirectory(prefix="spendguard_demo_")
        base_dir = Path(temp_obj.name)
        created_temp = True
    else:
        base_dir = work_dir
        base_dir.mkdir(parents=True, exist_ok=True)

    try:
        telemetry_db = base_dir / "demo_telemetry.db"
        session_db_url = f"sqlite+aiosqlite:///{base_dir / 'demo_sessions.db'}"
        memory_db = base_dir / "demo_memory.db"

        seed_database(telemetry_db)
        store = TelemetryStore(db_path=telemetry_db)
        # Bind module default store to demo store during run
        import app.data.store as store_mod

        prev_store = store_mod._default_store
        store_mod._default_store = store

        tracing = SpendGuardTracingManager(service_name="spendguard-hitl-demo")
        consolidator = AsyncIncidentMemoryConsolidator(db_path=memory_db)
        plugin = SpendGuardPlugin(
            store=store,
            tracing_manager=tracing,
            memory_consolidator=consolidator,
        )

        demo_llm = MultiRoleRouterLlm(model="deterministic-spendguard-router")
        demo_app = build_spendguard_app(
            app_name="app",
            coordinator_model=demo_llm,
            specialist_model=demo_llm,
            remediation_model=demo_llm,
            plugins=[plugin],
        )
        session_service = create_session_service(db_url=session_db_url)
        runner = Runner(
            app=demo_app,
            app_name="app",
            session_service=session_service,
            auto_create_session=True,
        )

        # ------------------------------------------------------------------
        # Workflow A: Compromised Dev Sandbox -> Pause -> Human APPROVES
        # ------------------------------------------------------------------
        approve_events_phase1: list[Event] = []
        async for ev in runner.run_async(
            user_id="secops-lead",
            session_id="session-hitl-approve",
            new_message=types.Content(
                role="user",
                parts=[
                    types.Part(
                        text="Urgent alert: investigate spend spike on dev-genai-sandbox-01"
                    )
                ],
            ),
        ):
            approve_events_phase1.append(ev)

        pending_approve_fc = find_pending_confirmation_call(approve_events_phase1)
        if pending_approve_fc is None:
            raise RuntimeError("Expected HITL confirmation pause for dev-genai-sandbox-01")

        logger.info(
            "Workflow A paused for HITL confirmation; submitting human APPROVAL",
            extra={
                "event_type": "hitl_demo_pause",
                "workflow": "pause_then_approve",
                "confirmation_call_id": pending_approve_fc.id,
            },
        )

        approve_events_phase2: list[Event] = []
        async for ev in runner.run_async(
            user_id="secops-lead",
            session_id="session-hitl-approve",
            new_message=build_hitl_confirmation_message(
                pending_approve_fc, confirmed=True
            ),
        ):
            approve_events_phase2.append(ev)

        # ------------------------------------------------------------------
        # Workflow B: Fine-tune Dev Spike -> Pause -> Human REJECTS -> Fallback
        # ------------------------------------------------------------------
        reject_events_phase1: list[Event] = []
        async for ev in runner.run_async(
            user_id="secops-lead",
            session_id="session-hitl-reject",
            new_message=types.Content(
                role="user",
                parts=[
                    types.Part(
                        text="Investigate unscheduled spend spike on dev-finetune-rejected-01"
                    )
                ],
            ),
        ):
            reject_events_phase1.append(ev)

        pending_reject_fc = find_pending_confirmation_call(reject_events_phase1)
        if pending_reject_fc is None:
            raise RuntimeError("Expected HITL confirmation pause for dev-finetune-rejected-01")

        logger.info(
            "Workflow B paused for HITL confirmation; submitting human REJECTION",
            extra={
                "event_type": "hitl_demo_pause",
                "workflow": "pause_then_reject",
                "confirmation_call_id": pending_reject_fc.id,
            },
        )

        reject_events_phase2: list[Event] = []
        async for ev in runner.run_async(
            user_id="secops-lead",
            session_id="session-hitl-reject",
            new_message=build_hitl_confirmation_message(
                pending_reject_fc, confirmed=False
            ),
        ):
            reject_events_phase2.append(ev)

        await consolidator.drain_pending_tasks()
        await runner.close()

        approve_audits = store.list_containment_audits("dev-genai-sandbox-01")
        reject_audits = store.list_containment_audits("dev-finetune-rejected-01")
        spans = tracing.get_finished_spans()

        summary = {
            "approve_workflow_statuses": [a["status"] for a in approve_audits],
            "reject_workflow_statuses": [a["status"] for a in reject_audits],
            "reject_workflow_actions": [a["action"] for a in reject_audits],
            "otel_span_count": len(spans),
        }
        logger.info(
            "Completed SpendGuard HITL Pause/Approve & Pause/Reject demonstration",
            extra={"event_type": "hitl_demo_completed", **summary},
        )
        store_mod._default_store = prev_store
        return summary
    finally:
        if created_temp:
            temp_obj.cleanup()


def main() -> None:
    """CLI entrypoint for the HITL Pause -> Approve and Pause -> Reject demo."""
    configure_json_logging()
    asyncio.run(run_hitl_demo_scenarios())


if __name__ == "__main__":
    main()
