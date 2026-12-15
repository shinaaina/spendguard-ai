"""Parallel investigation tools for FinOps velocity, SecOps compromise, and Business criticality.

Every tool validates inputs and outputs with explicit Pydantic v2 schemas and
returns structured `GuidedErrorResponse` dictionaries on missing projects or
incomplete telemetry so the LLM can self-recover cleanly without crashing.
"""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from app.data.store import get_telemetry_store
from app.observability.redaction import redact_text
from app.schemas.models import (
    BusinessCriticalityInput,
    BusinessCriticalityOutput,
    CompromiseSignalsInput,
    CompromiseSignalsOutput,
    EnvironmentTier,
    GuidedErrorResponse,
    SpendVelocityInput,
    SpendVelocityOutput,
)


def _unknown_project_error(project_id: str, valid_ids: list[str]) -> dict[str, Any]:
    return GuidedErrorResponse(
        error_code="PROJECT_NOT_FOUND",
        message=(
            f"Project '{project_id}' does not exist in the synthetic SpendGuard telemetry registry."
        ),
        recovery_instructions=[
            "Do NOT fabricate spend or security metrics for an unknown project.",
            "Verify the project identifier with the requester or select one of the valid_options below.",
        ],
        valid_options=valid_ids,
    ).model_dump()


def _validation_guided_error(tool_name: str, exc: ValidationError) -> dict[str, Any]:
    return GuidedErrorResponse(
        error_code="INVALID_TOOL_INPUT",
        message=f"Input validation failed for {tool_name}: {exc.errors()[0]['msg']}",
        recovery_instructions=[
            "Inspect parameter types and constraints in the tool docstring.",
            "Retry the tool call with a non-empty valid project_id string.",
        ],
        valid_options=get_telemetry_store().list_valid_project_ids(),
    ).model_dump()


def analyze_project_spend_velocity(project_id: str) -> dict[str, Any]:
    """Analyze cloud billing spend velocity against historical monthly baseline and project 24h exposure.

    Purpose:
        Quantifies how rapidly a cloud project is burning consumption-based budget
        compared to its 30-day baseline, identifies the primary SKU cost driver,
        and calculates projected 24-hour financial exposure.

    Args:
        project_id (str): Target synthetic cloud project identifier
            (for example, ``"dev-genai-sandbox-01"`` or ``"prod-checkout-core-01"``).

    Returns:
        dict[str, Any]: Validated ``SpendVelocityOutput`` dictionary on success containing:
            - ``status`` (``"success"``)
            - ``project_id`` (str)
            - ``billing_account_id`` (str)
            - ``monthly_baseline_usd`` (float)
            - ``current_window_spend_usd`` (float)
            - ``window_hours`` (float)
            - ``hourly_burn_rate_usd`` (float)
            - ``baseline_hourly_usd`` (float)
            - ``velocity_multiplier`` (float)
            - ``projected_24h_exposure_usd`` (float)
            - ``is_after_hours`` (bool)
            - ``top_sku_driver`` (str)
            - ``anomaly_severity`` (``"low"`` | ``"medium"`` | ``"high"`` | ``"critical"``)
        Or a ``GuidedErrorResponse`` dictionary (``status="error"``, ``error_code``,
        ``message``, ``recovery_instructions``, ``valid_options``) if ``project_id`` is invalid.
    """
    try:
        validated_in = SpendVelocityInput(project_id=project_id)
    except ValidationError as exc:
        return _validation_guided_error("analyze_project_spend_velocity", exc)

    store = get_telemetry_store()
    record = store.get_project(validated_in.project_id)
    if record is None:
        return _unknown_project_error(
            validated_in.project_id, store.list_valid_project_ids()
        )

    monthly_baseline = float(record["monthly_baseline_usd"])
    window_spend = float(record["current_window_spend_usd"])
    window_hours = float(record["window_hours"])

    baseline_hourly = max(monthly_baseline / 720.0, 0.01)
    hourly_burn = window_spend / window_hours
    multiplier = hourly_burn / baseline_hourly
    projected_24h = hourly_burn * 24.0

    if multiplier >= 100.0 or projected_24h >= 100_000.0:
        severity = "critical"
    elif multiplier >= 15.0 or projected_24h >= 25_000.0:
        severity = "high"
    elif multiplier >= 3.0:
        severity = "medium"
    else:
        severity = "low"

    output = SpendVelocityOutput(
        project_id=validated_in.project_id,
        billing_account_id=str(record["billing_account_id"]),
        monthly_baseline_usd=round(monthly_baseline, 2),
        current_window_spend_usd=round(window_spend, 2),
        window_hours=round(window_hours, 2),
        hourly_burn_rate_usd=round(hourly_burn, 2),
        baseline_hourly_usd=round(baseline_hourly, 4),
        velocity_multiplier=round(multiplier, 2),
        projected_24h_exposure_usd=round(projected_24h, 2),
        is_after_hours=bool(record["is_after_hours"]),
        top_sku_driver=str(record["top_sku_driver"]),
        anomaly_severity=severity,
    )
    return output.model_dump()


def inspect_api_credential_compromise_signals(project_id: str) -> dict[str, Any]:
    """Inspect cloud audit telemetry for leaked API keys, anomalous geo/IP bursts, and error spikes.

    Purpose:
        Determines whether an observed spend anomaly correlates with credential
        compromise (publicly leaked keys, untrusted ASN/Tor bursts, high 4xx/429
        enumeration ratios) or clean internal workload identities. Automatically
        redacts raw API keys, emails, and IPv4 addresses in evidence summaries.

    Args:
        project_id (str): Synthetic cloud project identifier to inspect
            (for example, ``"dev-genai-sandbox-01"``).

    Returns:
        dict[str, Any]: Validated ``CompromiseSignalsOutput`` dictionary on success containing:
            - ``status`` (``"success"``)
            - ``project_id`` (str)
            - ``compromise_confidence`` (``"none"`` | ``"low"`` | ``"medium"`` | ``"high"`` | ``"critical"``)
            - ``leaked_key_detected`` (bool)
            - ``credential_fingerprint`` (str)
            - ``anomalous_geo_regions`` (list[str])
            - ``suspicious_ip_count`` (int)
            - ``redacted_evidence_summary`` (str)
            - ``api_error_spike_ratio`` (float)
            - ``recommended_security_posture`` (str)
        Or a ``GuidedErrorResponse`` dictionary when ``project_id`` is unknown or
        security telemetry is incomplete (``error_code="INCOMPLETE_SECURITY_TELEMETRY"``).
    """
    try:
        validated_in = CompromiseSignalsInput(project_id=project_id)
    except ValidationError as exc:
        return _validation_guided_error("inspect_api_credential_compromise_signals", exc)

    store = get_telemetry_store()
    record = store.get_project(validated_in.project_id)
    if record is None:
        return _unknown_project_error(
            validated_in.project_id, store.list_valid_project_ids()
        )

    if (
        record.get("telemetry_completeness") != "complete"
        or record.get("compromise_confidence") is None
        or record.get("leaked_key_detected") is None
    ):
        return GuidedErrorResponse(
            error_code="INCOMPLETE_SECURITY_TELEMETRY",
            message=(
                f"Cloud Audit & Credential Scanner telemetry for '{validated_in.project_id}' "
                "is currently incomplete (stream lag / partial ingestion)."
            ),
            recovery_instructions=[
                "Do NOT guess or fabricate credential compromise indicators.",
                "Avoid destructive Tier 2 containment (revocation/suspension) while compromise evidence is missing.",
                "Apply Tier 0 'enhance_monitoring' and 'notify_project_owner', or 'escalate_incident_to_oncall' to verify audit ingestion.",
            ],
            valid_options=[
                "enhance_monitoring",
                "notify_project_owner",
                "escalate_incident_to_oncall",
            ],
        ).model_dump()

    leaked = bool(record["leaked_key_detected"])
    confidence = str(record["compromise_confidence"])
    suspicious_ips = list(record.get("suspicious_ips", []))

    if leaked or confidence in {"high", "critical"}:
        posture = (
            "Immediate credential containment recommended (revoke_compromised_credential "
            "or restrict_compromised_credential + apply_temporary_api_throttle via HITL)."
        )
    else:
        posture = (
            "No credential compromise detected; preserve workload availability and "
            "verify business change calendar before taking action."
        )

    output = CompromiseSignalsOutput(
        project_id=validated_in.project_id,
        compromise_confidence=confidence,  # type: ignore[arg-type]
        leaked_key_detected=leaked,
        credential_fingerprint=str(record["credential_fingerprint"]),
        anomalous_geo_regions=list(record.get("anomalous_geo_regions", [])),
        suspicious_ip_count=len(suspicious_ips),
        redacted_evidence_summary=redact_text(str(record.get("raw_security_notes") or "")),
        api_error_spike_ratio=float(record.get("api_error_spike_ratio") or 1.0),
        recommended_security_posture=posture,
    )
    return output.model_dump()


def evaluate_workload_business_criticality_and_calendar(project_id: str) -> dict[str, Any]:
    """Evaluate workload environment tier, downstream dependencies, change calendar, and owner ACK SLA.

    Purpose:
        Prevents costly false-positive outages by checking whether a project is
        ``development``, ``staging``, or ``production``, whether an approved
        commercial launch or load-test ticket (e.g., ``CHG-4092``) explains the
        spike, and whether the project owner has acknowledged paging alerts.

    Args:
        project_id (str): Synthetic cloud project identifier
            (for example, ``"prod-checkout-core-01"`` or ``"staging-llm-perf-01"``).

    Returns:
        dict[str, Any]: Validated ``BusinessCriticalityOutput`` dictionary on success containing:
            - ``status`` (``"success"``)
            - ``project_id`` (str)
            - ``environment_tier`` (``"development"`` | ``"staging"`` | ``"production"``)
            - ``business_criticality`` (``"low"`` | ``"medium"`` | ``"high"`` | ``"mission_critical"``)
            - ``dependent_services`` (list[str])
            - ``approved_change_ticket`` (str | None)
            - ``approved_event_description`` (str | None)
            - ``owner_contact_redacted`` (str)
            - ``owner_paged_minutes_ago`` (int | None)
            - ``owner_acknowledged`` (bool)
            - ``preauthorized_emergency_policy`` (str | None)
            - ``safe_to_throttle_or_contain`` (bool)
        Or a ``GuidedErrorResponse`` dictionary when ``project_id`` is unknown or
        change-calendar telemetry is incomplete.
    """
    try:
        validated_in = BusinessCriticalityInput(project_id=project_id)
    except ValidationError as exc:
        return _validation_guided_error(
            "evaluate_workload_business_criticality_and_calendar", exc
        )

    store = get_telemetry_store()
    record = store.get_project(validated_in.project_id)
    if record is None:
        return _unknown_project_error(
            validated_in.project_id, store.list_valid_project_ids()
        )

    if record.get("telemetry_completeness") != "complete":
        return GuidedErrorResponse(
            error_code="INCOMPLETE_CALENDAR_TELEMETRY",
            message=(
                f"Change-management calendar & service-dependency sync for "
                f"'{validated_in.project_id}' timed out with partial data "
                f"(environment_tier='{record['environment_tier']}')."
            ),
            recovery_instructions=[
                "Treat approved change calendar status as UNVERIFIED.",
                "Use non-disruptive Tier 0 actions ('enhance_monitoring', 'notify_project_owner') while awaiting owner confirmation.",
                "Do not execute Tier 2 containment without verified security compromise and HITL sign-off.",
            ],
            valid_options=[
                "enhance_monitoring",
                "notify_project_owner",
                "escalate_incident_to_oncall",
            ],
        ).model_dump()

    env_tier = EnvironmentTier(str(record["environment_tier"]))
    approved_ticket = record.get("approved_change_ticket")
    safe_to_contain = (
        env_tier != EnvironmentTier.PRODUCTION and approved_ticket is None
    )

    output = BusinessCriticalityOutput(
        project_id=validated_in.project_id,
        environment_tier=env_tier,
        business_criticality=record["business_criticality"],
        dependent_services=list(record.get("dependent_services", [])),
        approved_change_ticket=approved_ticket,
        approved_event_description=record.get("approved_event_description"),
        owner_contact_redacted=redact_text(str(record.get("owner_email") or "unknown")),
        owner_paged_minutes_ago=record.get("owner_paged_minutes_ago"),
        owner_acknowledged=bool(record.get("owner_acknowledged")),
        preauthorized_emergency_policy=record.get("preauthorized_emergency_policy"),
        safe_to_throttle_or_contain=safe_to_contain,
    )
    return output.model_dump()
