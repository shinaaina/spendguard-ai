"""Unit tests for history compaction, async memory consolidation, Secret Manager, and repo hygiene."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest
from google.adk.evaluation.eval_config import EvalConfig
from google.adk.evaluation.eval_set import EvalSet
from google.adk.events.event import Event
from google.genai import types

from app.config.secrets import SecretManagerProvider
from app.memory.compaction import (
    build_events_compaction_config,
    compact_event_window,
)
from app.memory.consolidator import AsyncIncidentMemoryConsolidator


async def test_sliding_window_event_compaction_redacts_and_grounds_tools() -> None:
    cfg = build_events_compaction_config(compaction_interval=6, overlap_size=2)
    assert cfg.compaction_interval == 6
    assert cfg.overlap_size == 2
    assert cfg.summarizer is not None

    events = [
        Event(
            author="user",
            content=types.Content(
                role="user",
                parts=[
                    types.Part(
                        text="Investigate dev-genai-sandbox-01 for owner@example.org"
                    )
                ],
            ),
        ),
        Event(
            author="financial_risk_agent",
            content=types.Content(
                role="model",
                parts=[
                    types.Part(
                        function_call=types.FunctionCall(
                            id="fc1",
                            name="analyze_project_spend_velocity",
                            args={"project_id": "dev-genai-sandbox-01"},
                        )
                    )
                ],
            ),
        ),
        Event(
            author="security_investigation_agent",
            content=types.Content(
                role="model",
                parts=[
                    types.Part(
                        text="Found leaked key AIzaSyFakeKeyInHistory1234567890 from 198.51.100.44"
                    )
                ],
            ),
        ),
        Event(
            author="user",
            content=types.Content(
                role="user", parts=[types.Part(text="Recent turn 1")]
            ),
        ),
        Event(
            author="spendguard_coordinator",
            content=types.Content(
                role="model", parts=[types.Part(text="Recent turn 2")]
            ),
        ),
    ]

    compacted = await compact_event_window(events, overlap_size=2)
    assert len(compacted) == 3  # 1 summary event + 2 retained tail events
    summary_event = compacted[0]
    assert summary_event.actions.compaction is not None
    compacted_text = summary_event.actions.compaction.compacted_content.parts[0].text
    assert compacted_text is not None
    assert "Conversation Language: English" in compacted_text
    assert "analyze_project_spend_velocity" in compacted_text
    assert "AIzaSyFakeKeyInHistory" not in compacted_text
    assert "[REDACTED_GCP_API_KEY]" in compacted_text
    assert "[REDACTED_EMAIL]" in compacted_text


async def test_async_memory_consolidator_non_blocking_and_redacted(
    tmp_path: Path,
) -> None:
    consolidator = AsyncIncidentMemoryConsolidator(db_path=tmp_path / "mem.db")
    task = consolidator.schedule_consolidation(
        session_id="sess-mem-01",
        invocation_id="inv-mem-01",
        project_id="dev-genai-sandbox-01",
        raw_notes=(
            "Compromised key sk-fakesecretmemorytoken1234567890 from 203.0.113.88; "
            "revoked credential via HITL for dev-owner@example.org."
        ),
        tools_observed=[
            "analyze_project_spend_velocity",
            "revoke_compromised_credential",
        ],
    )
    results = await consolidator.drain_pending_tasks()
    assert task.done()
    assert len(results) == 1

    matches = consolidator.search_memories("dev-genai-sandbox-01 revoked credential")
    assert len(matches) == 1
    saved_summary = matches[0]["redacted_summary"]
    assert "sk-fakesecret" not in saved_summary
    assert "203.0.113.88" not in saved_summary
    assert "dev-owner@example.org" not in saved_summary
    assert "[REDACTED_API_KEY]" in saved_summary


def test_secret_manager_provider_cloud_and_env_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Cloud Secret Manager mode
    mock_sm = MagicMock()
    mock_resp = MagicMock()
    mock_resp.payload.data = b"synth-secret-from-gcp-sm"
    mock_sm.access_secret_version.return_value = mock_resp

    cloud_provider = SecretManagerProvider(
        project_id="fictional-spendguard-demo-001",
        use_secret_manager=True,
        client=mock_sm,
    )
    val = cloud_provider.get_secret("spendguard-oncall-webhook-token")
    assert val == "synth-secret-from-gcp-sm"
    mock_sm.access_secret_version.assert_called_once()

    # 2. Fallback to env var if Secret Manager raises exception
    failing_sm = MagicMock()
    failing_sm.access_secret_version.side_effect = PermissionError("No GCP ADC locally")
    monkeypatch.setenv("SPENDGUARD_ONCALL_WEBHOOK_TOKEN", "local-env-fallback-token")
    fallback_provider = SecretManagerProvider(
        project_id="fictional-spendguard-demo-001",
        use_secret_manager=True,
        client=failing_sm,
    )
    assert (
        fallback_provider.get_secret("spendguard-oncall-webhook-token")
        == "local-env-fallback-token"
    )


def test_evalset_evalconfig_and_gitignore_security_hygiene() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    gitignore = (repo_root / ".gitignore").read_text(encoding="utf-8")
    for pattern in [".env", "*.tfvars", "*.db", ".adk/", "*credentials*.json"]:
        assert pattern in gitignore

    assert (repo_root / ".env.example").is_file()
    assert (repo_root / "terraform" / "terraform.tfvars.example").is_file()

    evalset = EvalSet.model_validate_json(
        (repo_root / "tests" / "eval" / "spendguard_golden.evalset.json").read_text(
            encoding="utf-8"
        )
    )
    assert len(evalset.eval_cases) == 6

    evalcfg = EvalConfig.model_validate_json(
        (repo_root / "tests" / "eval" / "eval_config.json").read_text(encoding="utf-8")
    )
    assert "tool_trajectory_avg_score" in evalcfg.criteria
