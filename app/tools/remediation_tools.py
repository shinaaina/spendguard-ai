"""Remediation tools: historical pattern lookup, blast-radius simulation, and HITL containment execution."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from google.adk.tools.tool_context import ToolContext
from pydantic import ValidationError

from app.callbacks.guardrails_plugin import evaluate_deterministic_containment_policy
from app.data.store import get_telemetry_store
from app.memory.consolidator import get_memory_consolidator
from app.observability.redaction import redact_text
from app.schemas.models import (
    ActionTier,
    BlastRadiusSimulationInput,
    BlastRadiusSimulationOutput,
    ContainmentAction,
    ContainmentExecutionInput,
    ContainmentExecutionOutput,
    EnvironmentTier,
    GuidedErrorResponse,
    HistoricalIncidentMatch,
    HistoricalPatternsInput,
    HistoricalPatternsOutput,
    action_to_tier,
)

_ROLLBACK_TEMPLATES: dict[ContainmentAction, str] = {
    ContainmentAction.ENHANCE_MONITORING: (
        "spendguard-ctl monitoring reset --project {project_id} --interval standard"
    ),
    ContainmentAction.NOTIFY_PROJECT_OWNER: (
        "No state rollback needed (non-disruptive notification)."
    ),
    ContainmentAction.ESCALATE_INCIDENT_TO_ONCALL: (
        "spendguard-ctl incident resolve --project {project_id} --reason false-alarm"
    ),
    ContainmentAction.APPLY_TEMPORARY_API_THROTTLE: (
        "spendguard-ctl quota restore-baseline --project {project_id} --target {target}"
    ),
    ContainmentAction.RESTRICT_COMPROMISED_CREDENTIAL: (
        "spendguard-ctl iam unrestrict-key --project {project_id} --credential {target}"
    ),
    ContainmentAction.REVOKE_COMPROMISED_CREDENTIAL: (
        "spendguard-ctl iam rotate-and-issue-replacement --project {project_id} --replaced-key {target}"
    ),
    ContainmentAction.ISOLATE_TARGET_SERVICE: (
        "spendguard-ctl network restore-egress --project {project_id} --service {target}"
    ),
    ContainmentAction.SUSPEND_NON_PROD_PROJECT: (
        "spendguard-ctl project unsuspend --project {project_id} --audit-ticket REQ-RESTORE"
    ),
}


def retrieve_historical_incident_patterns(
    environment_tier: str,
    leaked_key_detected: bool,
    has_approved_change_event: bool = False,
) -> dict[str, Any]:
    """Retrieve matching historical FinOps/SecOps incident patterns and consolidated lessons.

    Purpose:
        Grounds remediation planning in past postmortems (both static seeded
        incidents and dynamically consolidated session memories) so the agent
        avoids repeating historical false-positive outages or under-reacting to
        known credential-leak signatures.

    Args:
        environment_tier (str): Workload environment tier
            (``"development"``, ``"staging"``, or ``"production"``).
        leaked_key_detected (bool): ``True`` if compromised credentials or leaked
            API keys were identified during security investigation.
        has_approved_change_event (bool): ``True`` if an approved launch event or
            load-test change ticket (e.g., ``CHG-4092``) matches the traffic window.

    Returns:
        dict[str, Any]: Validated ``HistoricalPatternsOutput`` dictionary containing:
            - ``status`` (``"success"``)
            - ``query_summary`` (str)
            - ``matches`` (list[HistoricalIncidentMatch])
            - ``recommended_playbook`` (str)
        Or a ``GuidedErrorResponse`` dictionary if input validation fails.
    """
    try:
        validated_in = HistoricalPatternsInput(
            environment_tier=EnvironmentTier(environment_tier.lower().strip()),
            leaked_key_detected=leaked_key_detected,
            has_approved_change_event=has_approved_change_event,
        )
    except (ValueError, ValidationError) as exc:
        return GuidedErrorResponse(
            error_code="INVALID_HISTORICAL_QUERY",
            message=f"Invalid parameters for retrieve_historical_incident_patterns: {exc}",
            recovery_instructions=[
                "Pass environment_tier as one of: 'development', 'staging', 'production'.",
                "Pass boolean values for leaked_key_detected and has_approved_change_event.",
            ],
            valid_options=[tier.value for tier in EnvironmentTier],
        ).model_dump()

    store = get_telemetry_store()
    rows = store.query_historical_incidents(
        environment_tier=validated_in.environment_tier.value,
        leaked_key_detected=validated_in.leaked_key_detected,
        has_approved_change_event=validated_in.has_approved_change_event,
    )
    matches = [
        HistoricalIncidentMatch(
            incident_id=str(row["incident_id"]),
            pattern_title=str(row["pattern_title"]),
            environment_tier=EnvironmentTier(str(row["environment_tier"])),
            root_cause_summary=str(row["root_cause_summary"]),
            effective_action_taken=str(row["effective_action_taken"]),
            false_positive_lesson=str(row["false_positive_lesson"]),
        )
        for row in rows
    ]

    # Also check dynamically consolidated memories for relevant lessons
    memory_hits = get_memory_consolidator().search_memories(
        f"{validated_in.environment_tier.value} leaked={validated_in.leaked_key_detected}",
        limit=1,
    )
    if memory_hits and memory_hits[0].get("similarity_score", 0.0) > 0.25:
        top_mem = memory_hits[0]
        matches.append(
            HistoricalIncidentMatch(
                incident_id=str(top_mem["memory_id"]).upper(),
                pattern_title=f"Consolidated Session Memory ({top_mem['project_id']})",
                environment_tier=validated_in.environment_tier,
                root_cause_summary=str(top_mem["redacted_summary"])[:240],
                effective_action_taken=", ".join(top_mem.get("tools_observed", []))
                or "Graduated policy review",
                false_positive_lesson="Cross-check change calendar and credential evidence before Tier 2 actions.",
            )
        )

    if validated_in.has_approved_change_event and not validated_in.leaked_key_detected:
        playbook = (
            "PLAYBOOK-BENIGN-SURGE: Approved event with zero compromise signals -> "
            "Tier 0 ONLY (enhance_monitoring, plus notify_project_owner for staging load tests)."
        )
    elif validated_in.leaked_key_detected and validated_in.environment_tier != EnvironmentTier.PRODUCTION:
        playbook = (
            "PLAYBOOK-NONPROD-COMPROMISE: Simulate blast radius, escalate if owner SLA expired, "
            "and propose Tier 2 revoke_compromised_credential + apply_temporary_api_throttle (HITL required)."
        )
    else:
        playbook = (
            "PLAYBOOK-GRADUATED-TRIAGE: Start with Tier 0 monitoring/notification and "
            "simulate blast radius before proposing any consequential containment."
        )

    output = HistoricalPatternsOutput(
        query_summary=(
            f"env={validated_in.environment_tier.value}, "
            f"leaked_key={validated_in.leaked_key_detected}, "
            f"approved_event={validated_in.has_approved_change_event}"
        ),
        matches=matches,
        recommended_playbook=playbook,
    )
    return output.model_dump()


def simulate_containment_blast_radius(
    project_id: str,
    proposed_action: str,
    emergency_override: bool = False,
) -> dict[str, Any]:
    """Simulate downstream service impact, policy compliance, savings, and rollback plan before execution.

    Purpose:
        Evaluates what would happen if ``proposed_action`` were executed on
        ``project_id``, checking SpendGuard's deterministic policy engine,
        identifying impacted services, quantifying hourly burn reduction, and
        producing an explicit rollback command.

    Args:
        project_id (str): Synthetic cloud project identifier.
        proposed_action (str): Candidate action name from ``ContainmentAction``
            (e.g., ``"enhance_monitoring"``, ``"revoke_compromised_credential"``,
            ``"apply_temporary_api_throttle"``, ``"suspend_non_prod_project"``).
        emergency_override (bool): Optional flag indicating whether an executive
            emergency override is being simulated (defaults to ``False``).

    Returns:
        dict[str, Any]: Validated ``BlastRadiusSimulationOutput`` dictionary containing:
            - ``status`` (``"success"``)
            - ``project_id`` (str)
            - ``environment_tier`` (str)
            - ``proposed_action`` (str)
            - ``action_tier`` (str)
            - ``requires_hitl_approval`` (bool)
            - ``policy_allowed`` (bool)
            - ``policy_block_reason`` (str | None)
            - ``impacted_services`` (list[str])
            - ``estimated_hourly_savings_usd`` (float)
            - ``service_disruption_risk`` (``"none"`` | ``"low"`` | ``"moderate"`` | ``"severe"``)
            - ``rollback_plan`` (str)
        Or a ``GuidedErrorResponse`` dictionary if ``project_id`` or ``proposed_action`` is invalid.
    """
    store = get_telemetry_store()
    try:
        validated_in = BlastRadiusSimulationInput(
            project_id=project_id,
            proposed_action=ContainmentAction(proposed_action.strip()),
            emergency_override=emergency_override,
        )
    except (ValueError, ValidationError) as exc:
        return GuidedErrorResponse(
            error_code="INVALID_SIMULATION_INPUT",
            message=f"Invalid blast-radius simulation parameters: {exc}",
            recovery_instructions=[
                "Verify project_id exists and proposed_action is one of the valid ContainmentAction values."
            ],
            valid_options=[act.value for act in ContainmentAction],
        ).model_dump()

    record = store.get_project(validated_in.project_id)
    if record is None:
        return GuidedErrorResponse(
            error_code="PROJECT_NOT_FOUND",
            message=f"Cannot simulate blast radius: project '{validated_in.project_id}' was not found.",
            recovery_instructions=[
                "Select a valid synthetic project ID from valid_options."
            ],
            valid_options=store.list_valid_project_ids(),
        ).model_dump()

    env_tier = EnvironmentTier(str(record["environment_tier"]))
    action = validated_in.proposed_action
    tier = action_to_tier(action)
    requires_hitl = tier == ActionTier.TIER_2_CONSEQUENTIAL

    policy_err = evaluate_deterministic_containment_policy(
        project_record=record,
        action_raw=action.value,
        emergency_override=validated_in.emergency_override,
        human_confirmed=True if validated_in.emergency_override else None,
    )
    policy_allowed = policy_err is None
    policy_block_reason = policy_err.message if policy_err is not None else None

    hourly_burn = float(record["current_window_spend_usd"]) / float(record["window_hours"])
    dependents = list(record.get("dependent_services", []))

    if tier in {ActionTier.TIER_0_NON_DISRUPTIVE, ActionTier.TIER_1_ESCALATION}:
        savings_factor = 0.0
        disruption_risk = "none"
        impacted: list[str] = []
    elif action in {
        ContainmentAction.REVOKE_COMPROMISED_CREDENTIAL,
        ContainmentAction.RESTRICT_COMPROMISED_CREDENTIAL,
    }:
        savings_factor = 0.92
        disruption_risk = "low" if env_tier != EnvironmentTier.PRODUCTION else "moderate"
        impacted = dependents[:1]
    elif action == ContainmentAction.APPLY_TEMPORARY_API_THROTTLE:
        savings_factor = 0.78
        disruption_risk = "moderate" if env_tier == EnvironmentTier.PRODUCTION else "low"
        impacted = dependents
    else:
        savings_factor = 0.99
        disruption_risk = "severe" if env_tier == EnvironmentTier.PRODUCTION else "moderate"
        impacted = dependents

    rollback_plan = _ROLLBACK_TEMPLATES[action].format(
        project_id=validated_in.project_id,
        target=record.get("credential_fingerprint") or "project-default",
    )

    output = BlastRadiusSimulationOutput(
        project_id=validated_in.project_id,
        environment_tier=env_tier,
        proposed_action=action,
        action_tier=tier,
        requires_hitl_approval=requires_hitl,
        policy_allowed=policy_allowed,
        policy_block_reason=policy_block_reason,
        impacted_services=impacted,
        estimated_hourly_savings_usd=round(hourly_burn * savings_factor, 2),
        service_disruption_risk=disruption_risk,  # type: ignore[arg-type]
        rollback_plan=rollback_plan,
    )
    return output.model_dump()


def execute_graduated_containment_action(
    project_id: str,
    action: str,
    justification: str,
    target_resource: str = "project-default",
    emergency_override: bool = False,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Execute a graduated FinOps/SecOps containment action with deterministic guardrails and HITL confirmation.

    Purpose:
        Executes Tier 0 (non-disruptive) and Tier 1 (escalation) actions
        immediately, while enforcing Human-in-the-Loop (HITL) approval via
        ``tool_context.request_confirmation(...)`` on all Tier 2 consequential
        actions. Strictly blocks ``suspend_non_prod_project`` and
        ``isolate_target_service`` on ``production`` workloads in Python unless
        ``emergency_override=True`` AND explicit human confirmation are present.
        When a human rejects confirmation, logs the rejection, applies zero
        infrastructure changes, and returns safe Tier 0 fallback options.

    Args:
        project_id (str): Target synthetic cloud project identifier.
        action (str): Graduated containment action to execute:
            - Tier 0: ``"enhance_monitoring"``, ``"notify_project_owner"``
            - Tier 1: ``"escalate_incident_to_oncall"``
            - Tier 2 (HITL required): ``"apply_temporary_api_throttle"``,
              ``"restrict_compromised_credential"``, ``"revoke_compromised_credential"``,
              ``"isolate_target_service"``, ``"suspend_non_prod_project"``
        justification (str): Concise evidence-backed rationale (>= 10 chars)
            citing spend velocity, security findings, and business impact.
        target_resource (str): Specific credential fingerprint, service name, or
            ``"project-default"``.
        emergency_override (bool): Explicit override flag required alongside
            human confirmation for restricted production actions (default ``False``).
        tool_context (ToolContext | None): Injected ADK ``ToolContext`` used to
            pause/resume Tier 2 execution via ``request_confirmation``.

    Returns:
        dict[str, Any]: Validated ``ContainmentExecutionOutput`` dictionary containing:
            - ``status`` (``"executed"`` | ``"awaiting_hitl_approval"`` | ``"rejected_by_human"``)
            - ``execution_id`` (str)
            - ``project_id`` (str)
            - ``environment_tier`` (str)
            - ``action`` (str)
            - ``action_tier`` (str)
            - ``changes_applied`` (bool)
            - ``summary`` (str)
            - ``rollback_command`` (str)
            - ``safe_fallback_recommendations`` (list[str])
        Or a ``GuidedErrorResponse`` dictionary if validation fails or deterministic
        production policy blocks the action.
    """
    store = get_telemetry_store()

    # Defense-in-depth deterministic policy check before Pydantic/HITL processing
    raw_project_record = store.get_project(project_id.strip()) if project_id else None
    confirmation_obj = tool_context.tool_confirmation if tool_context is not None else None
    human_confirmed = None if confirmation_obj is None else bool(confirmation_obj.confirmed)

    policy_violation = evaluate_deterministic_containment_policy(
        project_record=raw_project_record,
        action_raw=action.strip() if isinstance(action, str) else str(action),
        emergency_override=emergency_override,
        human_confirmed=human_confirmed,
    )
    if policy_violation is not None:
        return policy_violation.model_dump()

    try:
        validated_in = ContainmentExecutionInput(
            project_id=project_id,
            action=ContainmentAction(action.strip()),
            justification=justification,
            target_resource=target_resource,
            emergency_override=emergency_override,
        )
    except (ValueError, ValidationError) as exc:
        return GuidedErrorResponse(
            error_code="INVALID_CONTAINMENT_INPUT",
            message=f"Containment input validation failed: {exc}",
            recovery_instructions=[
                "Provide a valid project_id, an approved ContainmentAction, and an evidence-backed justification (>= 10 characters)."
            ],
            valid_options=[act.value for act in ContainmentAction],
        ).model_dump()

    if raw_project_record is None:
        return GuidedErrorResponse(
            error_code="PROJECT_NOT_FOUND",
            message=f"Project '{validated_in.project_id}' was not found in telemetry state.",
            recovery_instructions=[
                "Verify the project_id against valid_options before attempting containment."
            ],
            valid_options=store.list_valid_project_ids(),
        ).model_dump()

    env_tier = EnvironmentTier(str(raw_project_record["environment_tier"]))
    tier = action_to_tier(validated_in.action)
    now_iso = datetime.now(tz=UTC).isoformat()
    exec_id = f"exec-{uuid.uuid4().hex[:10]}"
    redacted_justification = redact_text(validated_in.justification)
    rollback_cmd = _ROLLBACK_TEMPLATES[validated_in.action].format(
        project_id=validated_in.project_id,
        target=validated_in.target_resource,
    )

    # Tier 2 consequential actions ALWAYS require HITL confirmation
    if tier == ActionTier.TIER_2_CONSEQUENTIAL:
        if tool_context is None:
            return GuidedErrorResponse(
                error_code="HITL_CONTEXT_REQUIRED",
                message=(
                    f"Tier 2 consequential action '{validated_in.action.value}' cannot execute "
                    "without an active ADK ToolContext supporting Human-in-the-Loop confirmation."
                ),
                recovery_instructions=[
                    "Invoke through the SpendGuard ADK Runner/App with ResumabilityConfig(is_resumable=True), "
                    "or use Tier 0 non-disruptive actions ('enhance_monitoring', 'notify_project_owner')."
                ],
                valid_options=[
                    ContainmentAction.ENHANCE_MONITORING.value,
                    ContainmentAction.NOTIFY_PROJECT_OWNER.value,
                ],
            ).model_dump()

        if confirmation_obj is None:
            hint_msg = (
                f"HITL Approval Required: Execute Tier 2 '{validated_in.action.value}' on "
                f"{env_tier.value} project '{validated_in.project_id}' "
                f"(target='{validated_in.target_resource}', emergency_override={validated_in.emergency_override})."
            )
            tool_context.request_confirmation(
                hint=hint_msg,
                payload={
                    "project_id": validated_in.project_id,
                    "environment_tier": env_tier.value,
                    "action": validated_in.action.value,
                    "target_resource": validated_in.target_resource,
                    "emergency_override": validated_in.emergency_override,
                    "rollback_command": rollback_cmd,
                },
            )
            tool_context.actions.skip_summarization = True

            store.record_containment_audit(
                execution_id=exec_id,
                timestamp_utc=now_iso,
                project_id=validated_in.project_id,
                environment_tier=env_tier.value,
                action=validated_in.action.value,
                action_tier=tier.value,
                status="awaiting_hitl_approval",
                changes_applied=False,
                justification_redacted=redacted_justification,
                target_resource=validated_in.target_resource,
                emergency_override=validated_in.emergency_override,
            )

            return ContainmentExecutionOutput(
                status="awaiting_hitl_approval",
                execution_id=exec_id,
                project_id=validated_in.project_id,
                environment_tier=env_tier,
                action=validated_in.action,
                action_tier=tier,
                changes_applied=False,
                summary=hint_msg,
                rollback_command=rollback_cmd,
                safe_fallback_recommendations=[
                    ContainmentAction.ENHANCE_MONITORING.value,
                    ContainmentAction.NOTIFY_PROJECT_OWNER.value,
                ],
            ).model_dump()

        if not confirmation_obj.confirmed:
            store.record_containment_audit(
                execution_id=exec_id,
                timestamp_utc=now_iso,
                project_id=validated_in.project_id,
                environment_tier=env_tier.value,
                action=validated_in.action.value,
                action_tier=tier.value,
                status="rejected_by_human",
                changes_applied=False,
                justification_redacted=redacted_justification,
                target_resource=validated_in.target_resource,
                emergency_override=validated_in.emergency_override,
            )
            return ContainmentExecutionOutput(
                status="rejected_by_human",
                execution_id=exec_id,
                project_id=validated_in.project_id,
                environment_tier=env_tier,
                action=validated_in.action,
                action_tier=tier,
                changes_applied=False,
                summary=(
                    f"Human reviewer REJECTED Tier 2 action '{validated_in.action.value}' on "
                    f"'{validated_in.project_id}'. Zero infrastructure changes were executed. "
                    "Recommend immediate non-disruptive Tier 0 fallback."
                ),
                rollback_command="None required (zero changes applied).",
                safe_fallback_recommendations=[
                    ContainmentAction.ENHANCE_MONITORING.value,
                    ContainmentAction.NOTIFY_PROJECT_OWNER.value,
                    ContainmentAction.ESCALATE_INCIDENT_TO_ONCALL.value,
                ],
            ).model_dump()

    # Tier 0, Tier 1, or Human-Approved Tier 2 -> Execute & audit
    store.record_containment_audit(
        execution_id=exec_id,
        timestamp_utc=now_iso,
        project_id=validated_in.project_id,
        environment_tier=env_tier.value,
        action=validated_in.action.value,
        action_tier=tier.value,
        status="executed",
        changes_applied=True,
        justification_redacted=redacted_justification,
        target_resource=validated_in.target_resource,
        emergency_override=validated_in.emergency_override,
    )

    return ContainmentExecutionOutput(
        status="executed",
        execution_id=exec_id,
        project_id=validated_in.project_id,
        environment_tier=env_tier,
        action=validated_in.action,
        action_tier=tier,
        changes_applied=True,
        summary=(
            f"Successfully executed {tier.value} action '{validated_in.action.value}' on "
            f"'{validated_in.project_id}' (target='{validated_in.target_resource}')."
        ),
        rollback_command=rollback_cmd,
        safe_fallback_recommendations=[],
    ).model_dump()
