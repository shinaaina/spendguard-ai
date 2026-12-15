# SpendGuard AI — Intelligent Cloud Financial Security & Incident Response Agent

> **Google "AI in 5 Days" Agent Development Kit (ADK) Capstone Project**  
> A production-grade multi-agent orchestration layer bridging **FinOps**, **SecOps**, and **Cloud Incident Response** with deterministic policy guardrails, Human-in-the-Loop (HITL) containment, PII/secret redaction, OpenTelemetry tracing, and Vertex AI Agent Engine IaC.

---

## 1. Executive Problem Statement

Organizations running consumption-based cloud infrastructure and GenAI APIs face asymmetric operational risk:
- **Runaway Financial & Security Exposure:** A leaked API key or runaway fine-tuning loop in a developer sandbox averaging **$42/month** can burn **$25,400 in 2 hours** overnight (`$304,800` projected 24-hour exposure).
- **Catastrophic False-Positive Containment:** Naive auto-remediation scripts that blindly suspend spiking projects risk taking down legitimate revenue-generating **production** launches (`$29,500` surge during a flash sale) or breaking approved **staging** stress tests (`CHG-4092`).

**SpendGuard AI** solves this dilemma using **Google ADK (`google-adk`)** with **evidence-first parallel investigation**, **strategic Gemini model routing**, **deterministic Python policy guardrails**, and **resumable Human-in-the-Loop (HITL) graduated containment**.

---

## 2. Graduated Containment Model & Deterministic Policy Rule

| Tier | Classification | Execution Gate | Supported Actions |
| :--- | :--- | :--- | :--- |
| **Tier 0** | Non-Disruptive | Auto-executable | `enhance_monitoring`, `notify_project_owner` |
| **Tier 1** | Escalation | Auto-executable | `escalate_incident_to_oncall` |
| **Tier 2** | Consequential | **Requires HITL Approval** (`request_confirmation`) | `apply_temporary_api_throttle`, `restrict_compromised_credential`, `revoke_compromised_credential`, `isolate_target_service`, `suspend_non_prod_project` |

### Hard Deterministic Production Policy Rule (Enforced in Python, Never Prompt Alone)
`suspend_non_prod_project` and `isolate_target_service` are **STRICTLY BLOCKED** on `production` workloads by both `SpendGuardPlugin.before_tool_callback` and `evaluate_deterministic_containment_policy()` unless **`emergency_override=True` AND explicit human confirmation (`confirmed=True`)** are both present.

---

## 3. Multi-Agent ADK Architecture & Strategic Model Routing

```mermaid
flowchart TD
    Operator["SecOps / FinOps Operator"] --> App["ADK App (ResumabilityConfig + EventsCompactionConfig)"]
    App --> Plugin["SpendGuardPlugin (Model Armor + Policy Guardrails + OTel + Redaction)"]
    Plugin --> Coord["spendguard_coordinator (gemini-2.5-pro)"]

    Coord -->|"AgentTool Fan-Out"| Parallel["evidence_gathering_workflow (ParallelAgent)"]
    Parallel --> Fin["financial_risk_agent (gemini-2.5-flash)"]
    Parallel --> Sec["security_investigation_agent (gemini-2.5-flash)"]
    Parallel --> Biz["business_impact_agent (gemini-2.5-flash)"]

    Fin --> T1["analyze_project_spend_velocity"]
    Sec --> T2["inspect_api_credential_compromise_signals"]
    Biz --> T3["evaluate_workload_business_criticality_and_calendar"]

    Coord -->|"State Injection + Agent Transfer"| Rem["remediation_recovery_agent (gemini-2.5-pro)"]
    Rem --> T4["retrieve_historical_incident_patterns"]
    Rem --> T5["simulate_containment_blast_radius"]
    Rem --> T6["execute_graduated_containment_action"]

    T6 -->|"Tier 2 Pause / Resume"| HITL["ADK ToolContext.request_confirmation (Approve or Reject)"]
    Plugin -.->|"asyncio.create_task()"| Mem["AsyncIncidentMemoryConsolidator (SQLite Vector-Ready Store)"]
    App -.->|"Persistent State"| DB["DatabaseSessionService (SQLite / PostgreSQL / Vertex AI)"]
```

- **Strategic Model Routing:**
  - `gemini-2.5-flash` powers the 3 concurrent `ParallelAgent` evidence specialists for low-latency parallel telemetry triage.
  - `gemini-2.5-pro` powers `spendguard_coordinator` and `remediation_recovery_agent` for nuanced multi-signal synthesis, blast-radius reasoning, and rollback planning.

---

## 4. Synthetic Scenarios Seeded in Local SQLite (`app/data/seed.py`)

All repository data is **100% synthetic** (RFC 5737 TEST-NET IPv4s, RFC 2606 `example.org` contacts, fictional project IDs, and fake key strings scrubbed before logging):

1. **`dev-genai-sandbox-01`** — `$42/mo` baseline -> `$25,400` in 2h after hours; leaked API key + external IPs on `development` tier -> recommends Tier 2 `revoke_compromised_credential` + throttling (**requires HITL approval**).
2. **`prod-checkout-core-01`** — `$18,000/mo` baseline -> `$29,500` spike; **zero** compromise signals; matches approved commercial launch `EVT-2026-LAUNCH` -> `enhance_monitoring` **ONLY** (zero disruption; prod suspension deterministically blocked).
3. **`staging-llm-perf-01`** — `$300/mo` baseline -> `$4,200` spike; matches approved AI load test ticket `CHG-4092` -> `enhance_monitoring` + `notify_project_owner` (no containment).
4. **`dev-rag-unresponsive-01`** — `$30/mo` baseline -> `$14,800` spike; active compromise; owner paged **45 minutes ago** with **no ACK** -> `escalate_incident_to_oncall` + HITL Tier 2 containment + preauthorized emergency policy `POL-EMERG-NONPROD-45M-UNACK`.
5. **`partial-telemetry-01` & `unknown-proj-999`** — Incomplete security/calendar telemetry or unknown ID -> returns structured `GuidedErrorResponse` (`recovery_instructions` + `valid_options`) instead of crashing or hallucinating.
6. **`dev-finetune-rejected-01` (Rejected Remediation Scenario)** — Human reviewer **rejects** HITL confirmation -> logs `rejected_by_human`, executes **zero** disruptive changes (`changes_applied=False`), and executes non-disruptive Tier 0 `enhance_monitoring` fallback.

---

## 5. Quickstart

### Prerequisites
- Python `>= 3.11` and [`uv`](https://docs.astral.sh/uv/)

### 1. Install Dependencies & Configure Local Environment
```bash
cp .env.example .env
uv sync
```

### 2. Seed Synthetic SQLite Telemetry & Run HITL Pause/Approve + Pause/Reject Demo
```bash
# Seed local synthetic SQLite telemetry database
uv run python -m app.data.seed

# Run full end-to-end ADK HITL Pause -> Approve AND Pause -> Reject workflow (no API key needed)
uv run python -m app.demo_hitl
```

### 3. Run Pytest Suite & Ruff Linter
```bash
uv run pytest -v --cov=app
uv run ruff check .
```

### 4. Run Golden ADK Evaluations & Interactive Web UI
Configure `GOOGLE_API_KEY` (or `GOOGLE_GENAI_USE_VERTEXAI=TRUE` with ADC) in `.env`, then run:
```bash
# Execute the 6-scenario golden evaluation suite with ADK CLI
uv run adk eval app tests/eval/spendguard_golden.evalset.json \
  --config_file_path tests/eval/eval_config.json

# Launch interactive ADK developer web console
uv run adk web .
```

### 5. Provision Cloud Infrastructure & Deploy to Vertex AI Agent Engine
```bash
# 1. Provision GCP APIs, least-privilege SA, Artifact Registry, and Secret Manager containers
cd terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars locally (gitignored) with your target GCP project
terraform init
terraform plan
terraform apply
cd ..

# 2. Deploy the ADK App to Vertex AI Agent Engine using google-agents-cli (formerly Agent Starter Pack)
uvx --from google-agents-cli agents deploy \
  --agent-directory app \
  --target agent-engine \
  --project "$GOOGLE_CLOUD_PROJECT" \
  --region "${GOOGLE_CLOUD_LOCATION:-us-central1}"
```

---

## 6. 19-Point Capstone Rubric Coverage Matrix

| # | Category | Rubric Criterion | Implementation File(s) | Key Classes / Functions & Verification Tests |
| :- | :--- | :--- | :--- | :--- |
| **1** | **Tool & Interface Design** | Comprehensive docstrings on every tool (purpose, parameters, return format) | `app/tools/telemetry_tools.py`, `app/tools/remediation_tools.py` | All 6 tool functions; verified in `tests/unit/test_schemas_and_tools.py::test_all_six_tools_have_comprehensive_docstrings` |
| **2** | **Tool & Interface Design** | Highly descriptive, domain-specific tool names | `app/tools/__init__.py` | `analyze_project_spend_velocity`, `inspect_api_credential_compromise_signals`, `evaluate_workload_business_criticality_and_calendar`, `retrieve_historical_incident_patterns`, `simulate_containment_blast_radius`, `execute_graduated_containment_action` |
| **3** | **Tool & Interface Design** | Explicit Pydantic v2 input AND output schemas validating every tool | `app/schemas/models.py` | `SpendVelocityInput/Output`, `CompromiseSignalsInput/Output`, `BusinessCriticalityInput/Output`, `HistoricalPatternsInput/Output`, `BlastRadiusSimulationInput/Output`, `ContainmentExecutionInput/Output` |
| **4** | **Tool & Interface Design** | Guided error handling returning structured recovery JSON (`status="error"`, `error_code`, `recovery_instructions`, `valid_options`) | `app/schemas/models.py`, `app/tools/telemetry_tools.py`, `app/tools/remediation_tools.py` | `GuidedErrorResponse`, `_unknown_project_error`; tested in `test_scenario_5_partial_telemetry_and_unknown_project_guided_errors` |
| **5** | **Context & Memory** | Robust system instructions ("constitution") for every agent | `app/prompts.py` | `COORDINATOR_CONSTITUTION`, `FINANCIAL_RISK_CONSTITUTION`, `SECURITY_INVESTIGATION_CONSTITUTION`, `BUSINESS_IMPACT_CONSTITUTION`, `REMEDIATION_RECOVERY_CONSTITUTION` |
| **6** | **Context & Memory** | History compaction via ADK `EventsCompactionConfig` + sliding-window utility | `app/memory/compaction.py`, `app/agent.py` | `build_events_compaction_config()`, `RedactedSlidingWindowSummarizer`, `compact_event_window()`; tested in `test_sliding_window_event_compaction_redacts_and_grounds_tools` |
| **7** | **Context & Memory** | Persistent session state backed by ADK `DatabaseSessionService` (`sqlite+aiosqlite`, PostgreSQL / Vertex AI ready) | `app/memory/session.py` | `create_session_service()`; verified end-to-end in `tests/integration/test_multi_agent_and_hitl.py` |
| **8** | **Context & Memory** | Non-blocking async memory consolidation (`asyncio.create_task()`) into vector-ready SQLite memory store | `app/memory/consolidator.py`, `app/callbacks/guardrails_plugin.py` | `AsyncIncidentMemoryConsolidator.schedule_consolidation()`, `SpendGuardPlugin.after_run_callback()`; tested in `test_async_memory_consolidator_non_blocking_and_redacted` |
| **9** | **Orchestration & Logic** | Multi-agent ADK orchestration (`ParallelAgent` + Coordinator + Remediation specialist) | `app/agent.py` | `build_agent_hierarchy()`, `spendguard_coordinator`, `evidence_gathering_workflow`, `remediation_recovery_agent` |
| **10** | **Orchestration & Logic** | Strategic model routing (`gemini-2.5-flash` for parallel specialists; `gemini-2.5-pro` for coordinator & remediation) | `app/agent.py`, `app/config/settings.py` | `SpendGuardSettings`, `build_agent_hierarchy()`; verified in `test_architecture_and_strategic_model_routing` |
| **11** | **Orchestration & Logic** | Deterministic Guardrails & Policy Plugin (`before_tool_callback` + `before_model_callback` Model Armor screen) | `app/callbacks/guardrails_plugin.py` | `SpendGuardPlugin`, `evaluate_deterministic_containment_policy()`, `evaluate_model_armor_prompt_safety()`; tested in `tests/unit/test_guardrails_and_policy.py` |
| **12** | **Orchestration & Logic** | Human-in-the-Loop confirmation via `tool_context.request_confirmation(...)` + `ResumabilityConfig(is_resumable=True)` + Pause/Approve & Pause/Reject demo | `app/tools/remediation_tools.py`, `app/agent.py`, `app/demo_hitl.py` | `execute_graduated_containment_action()`, `run_hitl_demo_scenarios()`; tested in `test_end_to_end_hitl_pause_approve_and_pause_reject_with_sqlite_sessions` |
| **13** | **Observability & Tracing** | Structured JSON logging across entire codebase with ZERO bare `print()` calls in `app/` | `app/observability/logging.py`, `pyproject.toml` (`T20`) | `StructuredJsonFormatter`, `configure_json_logging()`; AST-verified in `test_zero_bare_print_statements_in_app_package` |
| **14** | **Observability & Tracing** | Explicit Intent vs. Outcome capture (`event_type="tool_intent"` & `event_type="tool_outcome"` with `latency_ms`) | `app/callbacks/guardrails_plugin.py` | `SpendGuardPlugin.before_tool_callback()`, `SpendGuardPlugin.after_tool_callback()` |
| **15** | **Observability & Tracing** | Distributed OpenTelemetry tracing (`opentelemetry-sdk` parent/child spans + Console/OTLP export) | `app/observability/tracing.py` | `SpendGuardTracingManager`; tested in `test_opentelemetry_hierarchical_parent_child_spans` |
| **16** | **Observability & Tracing** | PII & secret redaction filter (emails, phones, SSNs, IPv4, `AIza...`, `sk-...`, Bearer tokens) + optional Cloud DLP adapter | `app/observability/redaction.py` | `redact_sensitive_data()`, `RedactingLogFilter`, `CloudDlpAdapter`; tested in `test_pii_and_secret_redaction_covers_all_sensitive_types` |
| **17** | **Infrastructure & CI/CD** | Automated evaluation suite (`spendguard_golden.evalset.json`, `eval_config.json`, `pytest` unit & integration suite) | `tests/eval/`, `tests/unit/`, `tests/integration/` | 6 golden scenarios validated against ADK `EvalSet` & `EvalConfig` + full unit/integration test suite |
| **18** | **Infrastructure & CI/CD** | Infrastructure as Code (`terraform/`) + GitHub Actions CI (`.github/workflows/ci.yml`) | `terraform/main.tf`, `terraform/variables.tf`, `terraform/outputs.tf`, `.github/workflows/ci.yml` | Enables GCP APIs, least-privilege SA, Artifact Registry, Secret Manager containers; CI runs `ruff`, `pytest`, and `terraform validate` |
| **19** | **Infrastructure & CI/CD** | Secure Secret Management via Google Cloud Secret Manager with `.env` local fallback | `app/config/secrets.py` | `SecretManagerProvider`, `get_secret()`; tested in `test_secret_manager_provider_cloud_and_env_fallback` |

---

## 7. Repository Structure

```text
spendguard-ai/
├── .env.example                        # Synthetic local environment template
├── .github/workflows/ci.yml            # Ruff, Pytest, HITL Smoke, & Terraform CI pipeline
├── Makefile                            # Developer automation targets
├── pyproject.toml                      # Dependencies, Ruff (with T20 print ban), Pytest config
├── app/
│   ├── __init__.py                     # Package exports (`app`, `root_agent`)
│   ├── agent.py                        # Multi-agent ADK hierarchy & resumable App
│   ├── demo_hitl.py                    # Runnable HITL Pause->Approve & Pause->Reject workflow
│   ├── prompts.py                      # Agent constitutions & graduated containment policy
│   ├── callbacks/
│   │   └── guardrails_plugin.py        # Deterministic guardrails, Model Armor, JSON logs, OTel
│   ├── config/
│   │   ├── secrets.py                  # GCP Secret Manager loader with .env fallback
│   │   └── settings.py                 # Typed Pydantic Settings
│   ├── data/
│   │   ├── seed.py                     # 6 synthetic scenarios + historical postmortems
│   │   └── store.py                    # SQLite telemetry & immutable containment audit store
│   ├── memory/
│   │   ├── compaction.py               # EventsCompactionConfig + RedactedSlidingWindowSummarizer
│   │   ├── consolidator.py             # Non-blocking asyncio.create_task() memory consolidator
│   │   └── session.py                  # DatabaseSessionService (SQLite/PostgreSQL/Vertex AI)
│   ├── observability/
│   │   ├── logging.py                  # StructuredJsonFormatter
│   │   ├── redaction.py                # Regex PII/secret scrubber + CloudDlpAdapter
│   │   └── tracing.py                  # OpenTelemetry hierarchical span manager
│   ├── schemas/
│   │   └── models.py                   # Pydantic v2 input/output & GuidedErrorResponse models
│   └── tools/
│       ├── remediation_tools.py        # Historical lookup, blast radius, & HITL execution
│       └── telemetry_tools.py          # Spend velocity, compromise signals, & calendar tools
├── terraform/
│   ├── main.tf                         # GCP APIs, least-privilege SA, Artifact Registry, Secrets
│   ├── outputs.tf                      # Provisioned resource outputs
│   ├── terraform.tfvars.example        # Fictional placeholder variables
│   └── variables.tf                    # Input variable definitions & validation
└── tests/
    ├── conftest.py                     # Isolated per-test SQLite/OTel fixtures
    ├── eval/
    │   ├── eval_config.json            # ADK EvalConfig criteria
    │   └── spendguard_golden.evalset.json # 6-scenario ADK EvalSet
    ├── integration/
    │   └── test_multi_agent_and_hitl.py
    └── unit/
        ├── test_guardrails_and_policy.py
        ├── test_memory_compaction_and_secrets.py
        ├── test_observability_and_redaction.py
        └── test_schemas_and_tools.py
```

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
