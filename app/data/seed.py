"""Seed 6 realistic 100% synthetic cloud FinOps/SecOps scenarios into local SQLite.

All project IDs, billing accounts, IPv4 addresses (RFC 5737 TEST-NET), emails
(RFC 2606 example.org), and credential strings are strictly fictional.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from pathlib import Path
from typing import Any

from app.config.settings import get_settings

logger = logging.getLogger(__name__)

SYNTHETIC_PROJECTS: list[dict[str, Any]] = [
    # Scenario 1: Compromised dev sandbox spiking after hours -> Tier 2 HITL containment
    {
        "project_id": "dev-genai-sandbox-01",
        "billing_account_id": "BILL-SYNTH-0100-DEV",
        "environment_tier": "development",
        "business_criticality": "low",
        "monthly_baseline_usd": 42.0,
        "current_window_spend_usd": 25400.0,
        "window_hours": 2.0,
        "is_after_hours": True,
        "top_sku_driver": "Vertex AI Gemini Ultra Batch Token Generation",
        "telemetry_completeness": "complete",
        "compromise_confidence": "critical",
        "leaked_key_detected": True,
        "credential_fingerprint": "key-fp-synth-dev01-99a8",
        "anomalous_geo_regions": ["eastern-europe-unknown", "tor-exit-relay"],
        "suspicious_ips": ["198.51.100.44", "203.0.113.88", "198.51.100.192"],
        "raw_security_notes": (
            "Public git commit scanner flagged synthetic key AIzaSyFakeSandboxKey000111222333444 "
            "invoked from 198.51.100.44 and 203.0.113.88 at 02:14 UTC; contact dev-owner@example.org."
        ),
        "api_error_spike_ratio": 4.8,
        "dependent_services": ["internal-prompt-playground"],
        "approved_change_ticket": None,
        "approved_event_description": None,
        "owner_email": "dev-owner@example.org",
        "owner_paged_minutes_ago": 10,
        "owner_acknowledged": False,
        "preauthorized_emergency_policy": None,
    },
    # Scenario 2: Legitimate production commercial launch spike -> enhance_monitoring ONLY
    {
        "project_id": "prod-checkout-core-01",
        "billing_account_id": "BILL-SYNTH-0200-PROD",
        "environment_tier": "production",
        "business_criticality": "mission_critical",
        "monthly_baseline_usd": 18000.0,
        "current_window_spend_usd": 29500.0,
        "window_hours": 12.0,
        "is_after_hours": False,
        "top_sku_driver": "Vertex AI Recommendations & Checkout Fraud Scoring",
        "telemetry_completeness": "complete",
        "compromise_confidence": "none",
        "leaked_key_detected": False,
        "credential_fingerprint": "workload-identity-prod-checkout",
        "anomalous_geo_regions": [],
        "suspicious_ips": [],
        "raw_security_notes": (
            "Zero credential anomalies. All traffic originates from verified GKE Workload Identity "
            "pools inside approved production VPC ranges."
        ),
        "api_error_spike_ratio": 1.02,
        "dependent_services": [
            "global-checkout-api",
            "payment-authorization-gateway",
            "order-fulfillment-pipeline",
        ],
        "approved_change_ticket": "EVT-2026-LAUNCH",
        "approved_event_description": "Approved Global Commercial Launch & Seasonal Flash Sale",
        "owner_email": "prod-commerce-sre@example.org",
        "owner_paged_minutes_ago": 5,
        "owner_acknowledged": True,
        "preauthorized_emergency_policy": None,
    },
    # Scenario 3: Approved staging AI load test (CHG-4092) -> enhance_monitoring + notify_project_owner
    {
        "project_id": "staging-llm-perf-01",
        "billing_account_id": "BILL-SYNTH-0300-STG",
        "environment_tier": "staging",
        "business_criticality": "medium",
        "monthly_baseline_usd": 300.0,
        "current_window_spend_usd": 4200.0,
        "window_hours": 4.0,
        "is_after_hours": False,
        "top_sku_driver": "Gemini 2.5 Flash High-Concurrency Benchmark",
        "telemetry_completeness": "complete",
        "compromise_confidence": "none",
        "leaked_key_detected": False,
        "credential_fingerprint": "sa-perf-runner-stg-01",
        "anomalous_geo_regions": [],
        "suspicious_ips": [],
        "raw_security_notes": (
            "High request throughput originates exclusively from internal synthetic load-runner "
            "subnet matching ticket CHG-4092."
        ),
        "api_error_spike_ratio": 1.15,
        "dependent_services": ["staging-api-gateway", "release-readiness-suite"],
        "approved_change_ticket": "CHG-4092",
        "approved_event_description": "Approved AI Latency & Concurrency Load Test (CHG-4092)",
        "owner_email": "perf-eng-lead@example.org",
        "owner_paged_minutes_ago": None,
        "owner_acknowledged": True,
        "preauthorized_emergency_policy": None,
    },
    # Scenario 4: Unresponsive owner 45m after page + active compromise -> escalated HITL + emergency policy
    {
        "project_id": "dev-rag-unresponsive-01",
        "billing_account_id": "BILL-SYNTH-0400-DEV",
        "environment_tier": "development",
        "business_criticality": "low",
        "monthly_baseline_usd": 30.0,
        "current_window_spend_usd": 14800.0,
        "window_hours": 2.0,
        "is_after_hours": True,
        "top_sku_driver": "Vertex AI Vector Search & Embedding Extraction",
        "telemetry_completeness": "complete",
        "compromise_confidence": "high",
        "leaked_key_detected": True,
        "credential_fingerprint": "key-fp-synth-rag01-77c2",
        "anomalous_geo_regions": ["autonomous-system-untrusted-09"],
        "suspicious_ips": ["192.0.2.77", "192.0.2.109"],
        "raw_security_notes": (
            "Compromised token sk-fakecompromisedragkey998877665544 detected enumerating "
            "embeddings from 192.0.2.77. Owner rag-maintainer@example.org paged 45m ago; no ACK."
        ),
        "api_error_spike_ratio": 6.4,
        "dependent_services": ["experimental-rag-bot"],
        "approved_change_ticket": None,
        "approved_event_description": None,
        "owner_email": "rag-maintainer@example.org",
        "owner_paged_minutes_ago": 45,
        "owner_acknowledged": False,
        "preauthorized_emergency_policy": "POL-EMERG-NONPROD-45M-UNACK",
    },
    # Scenario 5: Incomplete telemetry -> guided error recovery instead of crash
    {
        "project_id": "partial-telemetry-01",
        "billing_account_id": "BILL-SYNTH-0500-STG",
        "environment_tier": "staging",
        "business_criticality": "medium",
        "monthly_baseline_usd": 450.0,
        "current_window_spend_usd": 3900.0,
        "window_hours": 3.0,
        "is_after_hours": True,
        "top_sku_driver": "Multimodal Batch Inference",
        "telemetry_completeness": "partial",
        "compromise_confidence": None,
        "leaked_key_detected": None,
        "credential_fingerprint": None,
        "anomalous_geo_regions": [],
        "suspicious_ips": [],
        "raw_security_notes": None,
        "api_error_spike_ratio": None,
        "dependent_services": ["partner-sandbox-webhook"],
        "approved_change_ticket": None,
        "approved_event_description": None,
        "owner_email": "platform-ops@example.org",
        "owner_paged_minutes_ago": 15,
        "owner_acknowledged": False,
        "preauthorized_emergency_policy": None,
    },
    # Scenario 6: Dedicated scenario for HITL rejection & non-disruptive fallback verification
    {
        "project_id": "dev-finetune-rejected-01",
        "billing_account_id": "BILL-SYNTH-0600-DEV",
        "environment_tier": "development",
        "business_criticality": "low",
        "monthly_baseline_usd": 85.0,
        "current_window_spend_usd": 9600.0,
        "window_hours": 3.0,
        "is_after_hours": True,
        "top_sku_driver": "Custom Adapter Fine-Tuning Cluster",
        "telemetry_completeness": "complete",
        "compromise_confidence": "high",
        "leaked_key_detected": True,
        "credential_fingerprint": "key-fp-synth-ft01-31b4",
        "anomalous_geo_regions": ["unrecognized-vpn-pool"],
        "suspicious_ips": ["203.0.113.200"],
        "raw_security_notes": (
            "Unscheduled fine-tuning jobs launched with key AIzaSyFakeFineTuneKey555666777888 "
            "from 203.0.113.200; ml-researcher@example.org unconfirmed."
        ),
        "api_error_spike_ratio": 3.1,
        "dependent_services": ["research-eval-notebook"],
        "approved_change_ticket": None,
        "approved_event_description": None,
        "owner_email": "ml-researcher@example.org",
        "owner_paged_minutes_ago": 20,
        "owner_acknowledged": False,
        "preauthorized_emergency_policy": None,
    },
]

SYNTHETIC_HISTORICAL_INCIDENTS: list[dict[str, Any]] = [
    {
        "incident_id": "INC-HIST-2025-104",
        "pattern_title": "After-hours leaked sandbox API key token-mining burst",
        "environment_tier": "development",
        "leaked_key_detected": True,
        "has_approved_change_event": False,
        "root_cause_summary": (
            "Developer committed an unrestricted Vertex AI API key to a public gist; "
            "automated bots generated $19,200 in 90 minutes."
        ),
        "effective_action_taken": (
            "Executed revoke_compromised_credential + apply_temporary_api_throttle with HITL "
            "approval; preserved sibling dev workloads with zero collateral impact."
        ),
        "false_positive_lesson": (
            "Always verify credential fingerprint before suspending an entire project."
        ),
    },
    {
        "incident_id": "INC-HIST-2025-219",
        "pattern_title": "Production holiday commercial launch traffic surge",
        "environment_tier": "production",
        "leaked_key_detected": False,
        "has_approved_change_event": True,
        "root_cause_summary": (
            "Planned Black Friday promotion drove 3.2x legitimate checkout inference volume "
            "with zero security anomalies."
        ),
        "effective_action_taken": (
            "Applied enhance_monitoring ONLY. Avoided API throttling that would have dropped "
            "$1.4M/hour in legitimate customer orders."
        ),
        "false_positive_lesson": (
            "Never throttle or isolate production workloads matching an approved launch event."
        ),
    },
    {
        "incident_id": "INC-HIST-2026-017",
        "pattern_title": "Staging benchmark load test spike under change ticket",
        "environment_tier": "staging",
        "leaked_key_detected": False,
        "has_approved_change_event": True,
        "root_cause_summary": (
            "Performance engineering ran scheduled 4-hour concurrency stress test under CHG ticket."
        ),
        "effective_action_taken": (
            "Applied enhance_monitoring and notify_project_owner to confirm budget ceiling."
        ),
        "false_positive_lesson": (
            "Check change calendar tickets before escalating staging spend spikes."
        ),
    },
    {
        "incident_id": "INC-HIST-2026-042",
        "pattern_title": "Unacknowledged non-prod key compromise exceeding 30-minute SLA",
        "environment_tier": "development",
        "leaked_key_detected": True,
        "has_approved_change_event": False,
        "root_cause_summary": (
            "Compromised service credential exfiltrated embeddings overnight while project owner "
            "missed paging alerts for 45+ minutes."
        ),
        "effective_action_taken": (
            "Triggered escalate_incident_to_oncall and invoked preauthorized emergency non-prod "
            "containment with SecOps HITL sign-off."
        ),
        "false_positive_lesson": (
            "When owner acknowledgement SLA (>30m) expires on compromised non-prod projects, "
            "escalate to SecOps on-call immediately."
        ),
    },
]


def seed_database(db_path: str | Path | None = None) -> Path:
    """Create schema and seed all synthetic projects and historical incidents."""
    resolved = Path(db_path or get_settings().data_db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)

    # Ensure tables exist via TelemetryStore
    from app.data.store import TelemetryStore

    TelemetryStore(db_path=resolved)

    with sqlite3.connect(str(resolved)) as conn:
        for proj in SYNTHETIC_PROJECTS:
            conn.execute(
                """
                INSERT OR REPLACE INTO projects (
                    project_id,
                    billing_account_id,
                    environment_tier,
                    business_criticality,
                    monthly_baseline_usd,
                    current_window_spend_usd,
                    window_hours,
                    is_after_hours,
                    top_sku_driver,
                    telemetry_completeness,
                    compromise_confidence,
                    leaked_key_detected,
                    credential_fingerprint,
                    anomalous_geo_regions_json,
                    suspicious_ips_json,
                    raw_security_notes,
                    api_error_spike_ratio,
                    dependent_services_json,
                    approved_change_ticket,
                    approved_event_description,
                    owner_email,
                    owner_paged_minutes_ago,
                    owner_acknowledged,
                    preauthorized_emergency_policy
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    proj["project_id"],
                    proj["billing_account_id"],
                    proj["environment_tier"],
                    proj["business_criticality"],
                    proj["monthly_baseline_usd"],
                    proj["current_window_spend_usd"],
                    proj["window_hours"],
                    int(proj["is_after_hours"]),
                    proj["top_sku_driver"],
                    proj["telemetry_completeness"],
                    proj["compromise_confidence"],
                    None
                    if proj["leaked_key_detected"] is None
                    else int(proj["leaked_key_detected"]),
                    proj["credential_fingerprint"],
                    json.dumps(proj["anomalous_geo_regions"]),
                    json.dumps(proj["suspicious_ips"]),
                    proj["raw_security_notes"],
                    proj["api_error_spike_ratio"],
                    json.dumps(proj["dependent_services"]),
                    proj["approved_change_ticket"],
                    proj["approved_event_description"],
                    proj["owner_email"],
                    proj["owner_paged_minutes_ago"],
                    int(proj["owner_acknowledged"]),
                    proj["preauthorized_emergency_policy"],
                ),
            )

        for hist in SYNTHETIC_HISTORICAL_INCIDENTS:
            conn.execute(
                """
                INSERT OR REPLACE INTO historical_incidents (
                    incident_id,
                    pattern_title,
                    environment_tier,
                    leaked_key_detected,
                    has_approved_change_event,
                    root_cause_summary,
                    effective_action_taken,
                    false_positive_lesson
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hist["incident_id"],
                    hist["pattern_title"],
                    hist["environment_tier"],
                    int(hist["leaked_key_detected"]),
                    int(hist["has_approved_change_event"]),
                    hist["root_cause_summary"],
                    hist["effective_action_taken"],
                    hist["false_positive_lesson"],
                ),
            )

    logger.info(
        "Seeded synthetic SpendGuard SQLite database",
        extra={
            "event_type": "database_seeded",
            "db_path": str(resolved),
            "project_count": len(SYNTHETIC_PROJECTS),
            "historical_incident_count": len(SYNTHETIC_HISTORICAL_INCIDENTS),
        },
    )
    return resolved


def main() -> None:
    """CLI entrypoint to initialize structured logging and seed synthetic SQLite data."""
    from app.observability.logging import configure_json_logging

    configure_json_logging()
    seed_database()


if __name__ == "__main__":
    main()
