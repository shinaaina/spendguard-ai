"""Multi-agent ADK orchestration and App configuration for SpendGuard AI.

Architecture & Strategic Model Routing:
1. `spendguard_coordinator` (`gemini-2.5-pro`) — Root Coordinator agent
2. `evidence_gathering_workflow` (`ParallelAgent`) — Concurrent specialist fan-out:
   - `financial_risk_agent` (`gemini-2.5-flash`)
   - `security_investigation_agent` (`gemini-2.5-flash`)
   - `business_impact_agent` (`gemini-2.5-flash`)
3. `remediation_recovery_agent` (`gemini-2.5-pro`) — Blast-radius simulation,
   historical incident grounding, and HITL graduated containment execution.
"""

from __future__ import annotations

import warnings

from google.adk.agents import LlmAgent, ParallelAgent
from google.adk.agents.context_cache_config import ContextCacheConfig
from google.adk.apps import App, ResumabilityConfig
from google.adk.models.base_llm import BaseLlm
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.agent_tool import AgentTool

from app.callbacks.guardrails_plugin import SpendGuardPlugin
from app.config.settings import get_settings
from app.memory.compaction import build_events_compaction_config
from app.observability.logging import configure_json_logging
from app.prompts import (
    BUSINESS_IMPACT_CONSTITUTION,
    COORDINATOR_CONSTITUTION,
    FINANCIAL_RISK_CONSTITUTION,
    REMEDIATION_RECOVERY_CONSTITUTION,
    SECURITY_INVESTIGATION_CONSTITUTION,
)
from app.tools.remediation_tools import (
    execute_graduated_containment_action,
    retrieve_historical_incident_patterns,
    simulate_containment_blast_radius,
)
from app.tools.telemetry_tools import (
    analyze_project_spend_velocity,
    evaluate_workload_business_criticality_and_calendar,
    inspect_api_credential_compromise_signals,
)

configure_json_logging()

ModelSpec = str | BaseLlm


def build_agent_hierarchy(
    *,
    coordinator_model: ModelSpec | None = None,
    specialist_model: ModelSpec | None = None,
    remediation_model: ModelSpec | None = None,
) -> tuple[LlmAgent, ParallelAgent, LlmAgent]:
    """Construct the SpendGuard multi-agent hierarchy with strategic model routing.

    Returns:
        Tuple of `(spendguard_coordinator, evidence_gathering_workflow, remediation_recovery_agent)`.
    """
    settings = get_settings()
    coord_llm = coordinator_model or settings.coordinator_model
    spec_llm = specialist_model or settings.specialist_model
    rem_llm = remediation_model or settings.remediation_model

    fin_agent = LlmAgent(
        name="financial_risk_agent",
        model=spec_llm,
        description=(
            "FinOps specialist that analyzes cloud project spend baseline vs. burn "
            "velocity and calculates 24-hour projected financial exposure."
        ),
        instruction=FINANCIAL_RISK_CONSTITUTION,
        tools=[analyze_project_spend_velocity],
        output_key="financial_findings",
    )

    sec_agent = LlmAgent(
        name="security_investigation_agent",
        model=spec_llm,
        description=(
            "SecOps specialist that inspects cloud audit telemetry for leaked API "
            "key patterns, anomalous geo/IP bursts, and error ratio spikes."
        ),
        instruction=SECURITY_INVESTIGATION_CONSTITUTION,
        tools=[inspect_api_credential_compromise_signals],
        output_key="security_findings",
    )

    biz_agent = LlmAgent(
        name="business_impact_agent",
        model=spec_llm,
        description=(
            "Business impact specialist that checks workload environment tier, "
            "service dependencies, approved change/launch calendars, and owner ACK SLA."
        ),
        instruction=BUSINESS_IMPACT_CONSTITUTION,
        tools=[evaluate_workload_business_criticality_and_calendar],
        output_key="business_findings",
    )

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        parallel_workflow = ParallelAgent(
            name="evidence_gathering_workflow",
            description=(
                "Runs financial_risk_agent, security_investigation_agent, and "
                "business_impact_agent concurrently to gather complete FinOps, "
                "SecOps, and Business/Calendar telemetry for a target project."
            ),
            sub_agents=[fin_agent, sec_agent, biz_agent],
        )

    remediation_agent = LlmAgent(
        name="remediation_recovery_agent",
        model=rem_llm,
        description=(
            "Remediation specialist that retrieves historical incident patterns, "
            "simulates containment blast radius, and executes graduated Tier 0/1/2 "
            "containment actions with HITL confirmation and rollback plans."
        ),
        instruction=REMEDIATION_RECOVERY_CONSTITUTION,
        tools=[
            retrieve_historical_incident_patterns,
            simulate_containment_blast_radius,
            execute_graduated_containment_action,
        ],
    )

    coordinator = LlmAgent(
        name="spendguard_coordinator",
        model=coord_llm,
        description=(
            "Root SpendGuard AI coordinator orchestrating concurrent FinOps/SecOps/Business "
            "evidence gathering and graduated incident containment."
        ),
        instruction=COORDINATOR_CONSTITUTION,
        tools=[AgentTool(agent=parallel_workflow)],
        sub_agents=[remediation_agent],
    )

    return coordinator, parallel_workflow, remediation_agent


def build_spendguard_app(
    *,
    app_name: str = "app",
    coordinator_model: ModelSpec | None = None,
    specialist_model: ModelSpec | None = None,
    remediation_model: ModelSpec | None = None,
    plugins: list[BasePlugin] | None = None,
    use_custom_summarizer: bool = True,
) -> App:
    """Wrap the root `spendguard_coordinator` in a resumable, compacted ADK `App`."""
    coordinator, _, _ = build_agent_hierarchy(
        coordinator_model=coordinator_model,
        specialist_model=specialist_model,
        remediation_model=remediation_model,
    )
    active_plugins = plugins if plugins is not None else [SpendGuardPlugin()]
    return App(
        name=app_name,
        root_agent=coordinator,
        plugins=active_plugins,
        resumability_config=ResumabilityConfig(is_resumable=True),
        events_compaction_config=build_events_compaction_config(
            use_custom_summarizer=use_custom_summarizer
        ),
        context_cache_config=ContextCacheConfig(
            cache_intervals=10,
            ttl_seconds=1800,
            min_tokens=2048,
        ),
    )


# Canonical module-level exports discovered by `adk web`, `adk run`, `adk eval`, and Agent Engine
root_agent, evidence_gathering_workflow, remediation_recovery_agent = (
    build_agent_hierarchy()
)
financial_risk_agent = evidence_gathering_workflow.sub_agents[0]
security_investigation_agent = evidence_gathering_workflow.sub_agents[1]
business_impact_agent = evidence_gathering_workflow.sub_agents[2]

app = App(
    name="app",
    root_agent=root_agent,
    plugins=[SpendGuardPlugin()],
    resumability_config=ResumabilityConfig(is_resumable=True),
    events_compaction_config=build_events_compaction_config(use_custom_summarizer=True),
    context_cache_config=ContextCacheConfig(
        cache_intervals=10,
        ttl_seconds=1800,
        min_tokens=2048,
    ),
)
