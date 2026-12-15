"""Unit tests for Pydantic v2 schemas, docstrings, synthetic scenarios, and guided error recovery."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.schemas.models import (
    ActionTier,
    BlastRadiusSimulationOutput,
    BusinessCriticalityOutput,
    CompromiseSignalsOutput,
    ContainmentAction,
    ContainmentExecutionInput,
    EnvironmentTier,
    GuidedErrorResponse,
    HistoricalPatternsOutput,
    SpendVelocityOutput,
    action_to_tier,
)
from app.tools import (
    analyze_project_spend_velocity,
    evaluate_workload_business_criticality_and_calendar,
    execute_graduated_containment_action,
    inspect_api_credential_compromise_signals,
    retrieve_historical_incident_patterns,
    simulate_containment_blast_radius,
)


def test_all_six_tools_have_comprehensive_docstrings() -> None:
    tools = [
        analyze_project_spend_velocity,
        inspect_api_credential_compromise_signals,
        evaluate_workload_business_criticality_and_calendar,
        retrieve_historical_incident_patterns,
        simulate_containment_blast_radius,
        execute_graduated_containment_action,
    ]
    for tool_fn in tools:
        doc = tool_fn.__doc__ or ""
        assert len(doc) >= 250, f"Docstring too short on {tool_fn.__name__}"
        assert "Purpose:" in doc
        assert "Args:" in doc
        assert "Returns:" in doc


def test_graduated_action_tier_mapping() -> None:
    assert action_to_tier(ContainmentAction.ENHANCE_MONITORING) == ActionTier.TIER_0_NON_DISRUPTIVE
    assert action_to_tier(ContainmentAction.NOTIFY_PROJECT_OWNER) == ActionTier.TIER_0_NON_DISRUPTIVE
    assert action_to_tier(ContainmentAction.ESCALATE_INCIDENT_TO_ONCALL) == ActionTier.TIER_1_ESCALATION
    assert action_to_tier(ContainmentAction.APPLY_TEMPORARY_API_THROTTLE) == ActionTier.TIER_2_CONSEQUENTIAL
    assert action_to_tier(ContainmentAction.RESTRICT_COMPROMISED_CREDENTIAL) == ActionTier.TIER_2_CONSEQUENTIAL
    assert action_to_tier(ContainmentAction.REVOKE_COMPROMISED_CREDENTIAL) == ActionTier.TIER_2_CONSEQUENTIAL
    assert action_to_tier(ContainmentAction.ISOLATE_TARGET_SERVICE) == ActionTier.TIER_2_CONSEQUENTIAL
    assert action_to_tier(ContainmentAction.SUSPEND_NON_PROD_PROJECT) == ActionTier.TIER_2_CONSEQUENTIAL


def test_pydantic_input_rejects_trivial_justification() -> None:
    with pytest.raises(ValidationError):
        ContainmentExecutionInput(
            project_id="dev-genai-sandbox-01",
            action=ContainmentAction.ENHANCE_MONITORING,
            justification="short",
        )


def test_scenario_1_compromised_dev_sandbox_telemetry(isolated_env: dict) -> None:
    fin = SpendVelocityOutput.model_validate(
        analyze_project_spend_velocity("dev-genai-sandbox-01")
    )
    assert fin.monthly_baseline_usd == 42.0
    assert fin.current_window_spend_usd == 25400.0
    assert fin.projected_24h_exposure_usd == 304800.0
    assert fin.is_after_hours is True
    assert fin.anomaly_severity == "critical"

    sec = CompromiseSignalsOutput.model_validate(
        inspect_api_credential_compromise_signals("dev-genai-sandbox-01")
    )
    assert sec.leaked_key_detected is True
    assert sec.compromise_confidence == "critical"
    assert sec.suspicious_ip_count == 3
    assert "AIza" not in sec.redacted_evidence_summary
    assert "[REDACTED_GCP_API_KEY]" in sec.redacted_evidence_summary
    assert "[REDACTED_IPV4]" in sec.redacted_evidence_summary
    assert "[REDACTED_EMAIL]" in sec.redacted_evidence_summary

    biz = BusinessCriticalityOutput.model_validate(
        evaluate_workload_business_criticality_and_calendar("dev-genai-sandbox-01")
    )
    assert biz.environment_tier == EnvironmentTier.DEVELOPMENT
    assert biz.safe_to_throttle_or_contain is True


def test_scenario_2_prod_commercial_launch_benign_surge(isolated_env: dict) -> None:
    sec = CompromiseSignalsOutput.model_validate(
        inspect_api_credential_compromise_signals("prod-checkout-core-01")
    )
    assert sec.leaked_key_detected is False
    assert sec.compromise_confidence == "none"

    biz = BusinessCriticalityOutput.model_validate(
        evaluate_workload_business_criticality_and_calendar("prod-checkout-core-01")
    )
    assert biz.environment_tier == EnvironmentTier.PRODUCTION
    assert biz.approved_change_ticket == "EVT-2026-LAUNCH"
    assert biz.safe_to_throttle_or_contain is False


def test_scenario_3_staging_approved_load_test_chg_4092(isolated_env: dict) -> None:
    biz = BusinessCriticalityOutput.model_validate(
        evaluate_workload_business_criticality_and_calendar("staging-llm-perf-01")
    )
    assert biz.environment_tier == EnvironmentTier.STAGING
    assert biz.approved_change_ticket == "CHG-4092"
    assert biz.safe_to_throttle_or_contain is False


def test_scenario_4_unresponsive_owner_45m_emergency_policy(isolated_env: dict) -> None:
    biz = BusinessCriticalityOutput.model_validate(
        evaluate_workload_business_criticality_and_calendar("dev-rag-unresponsive-01")
    )
    assert biz.owner_paged_minutes_ago == 45
    assert biz.owner_acknowledged is False
    assert biz.preauthorized_emergency_policy == "POL-EMERG-NONPROD-45M-UNACK"


def test_scenario_5_partial_telemetry_and_unknown_project_guided_errors(
    isolated_env: dict,
) -> None:
    unknown_err = GuidedErrorResponse.model_validate(
        analyze_project_spend_velocity("unknown-proj-999")
    )
    assert unknown_err.status == "error"
    assert unknown_err.error_code == "PROJECT_NOT_FOUND"
    assert "dev-genai-sandbox-01" in unknown_err.valid_options
    assert len(unknown_err.recovery_instructions) >= 1

    sec_partial = GuidedErrorResponse.model_validate(
        inspect_api_credential_compromise_signals("partial-telemetry-01")
    )
    assert sec_partial.error_code == "INCOMPLETE_SECURITY_TELEMETRY"
    assert "enhance_monitoring" in sec_partial.valid_options

    biz_partial = GuidedErrorResponse.model_validate(
        evaluate_workload_business_criticality_and_calendar("partial-telemetry-01")
    )
    assert biz_partial.error_code == "INCOMPLETE_CALENDAR_TELEMETRY"


def test_historical_patterns_and_blast_radius_simulation(isolated_env: dict) -> None:
    hist = HistoricalPatternsOutput.model_validate(
        retrieve_historical_incident_patterns(
            environment_tier="development",
            leaked_key_detected=True,
            has_approved_change_event=False,
        )
    )
    assert len(hist.matches) >= 1
    assert "PLAYBOOK-NONPROD-COMPROMISE" in hist.recommended_playbook

    sim = BlastRadiusSimulationOutput.model_validate(
        simulate_containment_blast_radius(
            project_id="dev-genai-sandbox-01",
            proposed_action="revoke_compromised_credential",
        )
    )
    assert sim.requires_hitl_approval is True
    assert sim.policy_allowed is True
    assert sim.estimated_hourly_savings_usd > 10000.0
    assert "spendguard-ctl iam" in sim.rollback_plan
