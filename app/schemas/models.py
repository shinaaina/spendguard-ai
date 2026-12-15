"""Explicit Pydantic v2 input/output schemas and guided error models for SpendGuard AI."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EnvironmentTier(StrEnum):
    """Cloud workload environment classification."""

    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


class ActionTier(StrEnum):
    """Graduated containment tier model."""

    TIER_0_NON_DISRUPTIVE = "tier_0_non_disruptive"
    TIER_1_ESCALATION = "tier_1_escalation"
    TIER_2_CONSEQUENTIAL = "tier_2_consequential"


class ContainmentAction(StrEnum):
    """Supported graduated containment and response actions."""

    # Tier 0 — Non-disruptive
    ENHANCE_MONITORING = "enhance_monitoring"
    NOTIFY_PROJECT_OWNER = "notify_project_owner"

    # Tier 1 — Escalation
    ESCALATE_INCIDENT_TO_ONCALL = "escalate_incident_to_oncall"

    # Tier 2 — Consequential (Requires HITL Confirmation)
    APPLY_TEMPORARY_API_THROTTLE = "apply_temporary_api_throttle"
    RESTRICT_COMPROMISED_CREDENTIAL = "restrict_compromised_credential"
    REVOKE_COMPROMISED_CREDENTIAL = "revoke_compromised_credential"
    ISOLATE_TARGET_SERVICE = "isolate_target_service"
    SUSPEND_NON_PROD_PROJECT = "suspend_non_prod_project"


TIER_MAP: dict[ContainmentAction, ActionTier] = {
    ContainmentAction.ENHANCE_MONITORING: ActionTier.TIER_0_NON_DISRUPTIVE,
    ContainmentAction.NOTIFY_PROJECT_OWNER: ActionTier.TIER_0_NON_DISRUPTIVE,
    ContainmentAction.ESCALATE_INCIDENT_TO_ONCALL: ActionTier.TIER_1_ESCALATION,
    ContainmentAction.APPLY_TEMPORARY_API_THROTTLE: ActionTier.TIER_2_CONSEQUENTIAL,
    ContainmentAction.RESTRICT_COMPROMISED_CREDENTIAL: ActionTier.TIER_2_CONSEQUENTIAL,
    ContainmentAction.REVOKE_COMPROMISED_CREDENTIAL: ActionTier.TIER_2_CONSEQUENTIAL,
    ContainmentAction.ISOLATE_TARGET_SERVICE: ActionTier.TIER_2_CONSEQUENTIAL,
    ContainmentAction.SUSPEND_NON_PROD_PROJECT: ActionTier.TIER_2_CONSEQUENTIAL,
}

PRODUCTION_HARD_BLOCKED_ACTIONS: frozenset[ContainmentAction] = frozenset(
    {
        ContainmentAction.SUSPEND_NON_PROD_PROJECT,
        ContainmentAction.ISOLATE_TARGET_SERVICE,
    }
)


def action_to_tier(action: ContainmentAction | str) -> ActionTier:
    """Resolve the graduated containment tier for a given action."""
    parsed = ContainmentAction(action)
    return TIER_MAP[parsed]


class GuidedErrorResponse(BaseModel):
    """Structured self-recovery error payload returned to the LLM instead of raising crashes."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["error"] = "error"
    error_code: str = Field(..., description="Machine-readable error classification code.")
    message: str = Field(..., description="Human/LLM-readable explanation of what went wrong.")
    recovery_instructions: list[str] = Field(
        ...,
        min_length=1,
        description="Concrete next steps the agent should follow to recover safely.",
    )
    valid_options: list[str] = Field(
        default_factory=list,
        description="Valid project IDs, action names, or fallback options available.",
    )


# ---------------------------------------------------------------------------
# 1. analyze_project_spend_velocity
# ---------------------------------------------------------------------------
class SpendVelocityInput(BaseModel):
    """Validated input schema for `analyze_project_spend_velocity`."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    project_id: str = Field(
        ...,
        min_length=3,
        max_length=80,
        description="Synthetic cloud project identifier (e.g., 'dev-genai-sandbox-01').",
    )


class SpendVelocityOutput(BaseModel):
    """Validated output schema for `analyze_project_spend_velocity`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    project_id: str
    billing_account_id: str
    monthly_baseline_usd: float = Field(..., ge=0.0)
    current_window_spend_usd: float = Field(..., ge=0.0)
    window_hours: float = Field(..., gt=0.0)
    hourly_burn_rate_usd: float = Field(..., ge=0.0)
    baseline_hourly_usd: float = Field(..., ge=0.0)
    velocity_multiplier: float = Field(..., ge=0.0)
    projected_24h_exposure_usd: float = Field(..., ge=0.0)
    is_after_hours: bool
    top_sku_driver: str
    anomaly_severity: Literal["low", "medium", "high", "critical"]


# ---------------------------------------------------------------------------
# 2. inspect_api_credential_compromise_signals
# ---------------------------------------------------------------------------
class CompromiseSignalsInput(BaseModel):
    """Validated input schema for `inspect_api_credential_compromise_signals`."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    project_id: str = Field(
        ...,
        min_length=3,
        max_length=80,
        description="Synthetic cloud project identifier to inspect for API/credential compromise.",
    )


class CompromiseSignalsOutput(BaseModel):
    """Validated output schema for `inspect_api_credential_compromise_signals`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    project_id: str
    compromise_confidence: Literal["none", "low", "medium", "high", "critical"]
    leaked_key_detected: bool
    credential_fingerprint: str
    anomalous_geo_regions: list[str]
    suspicious_ip_count: int = Field(..., ge=0)
    redacted_evidence_summary: str
    api_error_spike_ratio: float = Field(..., ge=0.0)
    recommended_security_posture: str


# ---------------------------------------------------------------------------
# 3. evaluate_workload_business_criticality_and_calendar
# ---------------------------------------------------------------------------
class BusinessCriticalityInput(BaseModel):
    """Validated input schema for `evaluate_workload_business_criticality_and_calendar`."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    project_id: str = Field(
        ...,
        min_length=3,
        max_length=80,
        description="Synthetic cloud project identifier to evaluate business impact and calendars.",
    )


class BusinessCriticalityOutput(BaseModel):
    """Validated output schema for `evaluate_workload_business_criticality_and_calendar`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    project_id: str
    environment_tier: EnvironmentTier
    business_criticality: Literal["low", "medium", "high", "mission_critical"]
    dependent_services: list[str]
    approved_change_ticket: str | None = None
    approved_event_description: str | None = None
    owner_contact_redacted: str
    owner_paged_minutes_ago: int | None = None
    owner_acknowledged: bool
    preauthorized_emergency_policy: str | None = None
    safe_to_throttle_or_contain: bool


# ---------------------------------------------------------------------------
# 4. retrieve_historical_incident_patterns
# ---------------------------------------------------------------------------
class HistoricalPatternsInput(BaseModel):
    """Validated input schema for `retrieve_historical_incident_patterns`."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    environment_tier: EnvironmentTier = Field(
        ...,
        description="Environment tier ('development', 'staging', or 'production').",
    )
    leaked_key_detected: bool = Field(
        ...,
        description="Whether credential compromise or leaked API key indicators were detected.",
    )
    has_approved_change_event: bool = Field(
        default=False,
        description="Whether an approved commercial event or load test ticket matches the spike.",
    )


class HistoricalIncidentMatch(BaseModel):
    """Single historical incident pattern record."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    pattern_title: str
    environment_tier: EnvironmentTier
    root_cause_summary: str
    effective_action_taken: str
    false_positive_lesson: str


class HistoricalPatternsOutput(BaseModel):
    """Validated output schema for `retrieve_historical_incident_patterns`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    query_summary: str
    matches: list[HistoricalIncidentMatch]
    recommended_playbook: str


# ---------------------------------------------------------------------------
# 5. simulate_containment_blast_radius
# ---------------------------------------------------------------------------
class BlastRadiusSimulationInput(BaseModel):
    """Validated input schema for `simulate_containment_blast_radius`."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    project_id: str = Field(
        ...,
        min_length=3,
        max_length=80,
        description="Target synthetic cloud project ID.",
    )
    proposed_action: ContainmentAction = Field(
        ...,
        description="Proposed containment action to simulate before execution.",
    )
    emergency_override: bool = Field(
        default=False,
        description="Whether an explicit executive/security emergency override is asserted.",
    )


class BlastRadiusSimulationOutput(BaseModel):
    """Validated output schema for `simulate_containment_blast_radius`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["success"] = "success"
    project_id: str
    environment_tier: EnvironmentTier
    proposed_action: ContainmentAction
    action_tier: ActionTier
    requires_hitl_approval: bool
    policy_allowed: bool
    policy_block_reason: str | None = None
    impacted_services: list[str]
    estimated_hourly_savings_usd: float = Field(..., ge=0.0)
    service_disruption_risk: Literal["none", "low", "moderate", "severe"]
    rollback_plan: str


# ---------------------------------------------------------------------------
# 6. execute_graduated_containment_action
# ---------------------------------------------------------------------------
class ContainmentExecutionInput(BaseModel):
    """Validated input schema for `execute_graduated_containment_action`."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    project_id: str = Field(
        ...,
        min_length=3,
        max_length=80,
        description="Target synthetic cloud project ID.",
    )
    action: ContainmentAction = Field(
        ...,
        description="Graduated containment action to execute.",
    )
    justification: str = Field(
        ...,
        min_length=10,
        max_length=1000,
        description="Evidence-backed justification linking financial, security, and business signals.",
    )
    target_resource: str = Field(
        default="project-default",
        min_length=2,
        max_length=120,
        description="Specific credential fingerprint, API service, or project target.",
    )
    emergency_override: bool = Field(
        default=False,
        description="Explicit emergency override flag required (alongside HITL) for restricted prod actions.",
    )

    @field_validator("justification")
    @classmethod
    def validate_justification_not_trivial(cls, value: str) -> str:
        if len(value.strip()) < 10:
            raise ValueError("Justification must contain at least 10 characters of evidence.")
        return value.strip()


class ContainmentExecutionOutput(BaseModel):
    """Validated output schema for `execute_graduated_containment_action`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["executed", "awaiting_hitl_approval", "rejected_by_human"]
    execution_id: str
    project_id: str
    environment_tier: EnvironmentTier
    action: ContainmentAction
    action_tier: ActionTier
    changes_applied: bool
    summary: str
    rollback_command: str
    safe_fallback_recommendations: list[str] = Field(default_factory=list)
