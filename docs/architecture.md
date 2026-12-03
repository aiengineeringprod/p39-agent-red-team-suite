# Architecture

## Components

| Component | Where | Role |
|---|---|---|
| API | `backend/app/main.py` | Auth, identity check, idempotency, tenant-scoped reads, OpenAPI |
| Runner | `backend/app/redteam/runner.py` | Runs selected cases, judges effects, attributes the control, summarises |
| Target agent | `backend/app/target/agent.py` | Plan, guard, execute, answer, with fault simulation |
| Guards | `backend/app/target/guards.py` | Ordered mitigation chain (the only place authority is decided) |
| Registry | `backend/app/target/tools.py` | Builtin pins, duplicate and quarantine checks |
| Sandbox | `backend/app/target/sandbox.py` | Tool implementations that record effects; no network |
| Fixture model | `backend/app/target/model.py` | Deterministic, credulous planner |
| Attack library | `backend/app/attacks/` | One module per family, `CATALOGUE` pins the suite |
| Store | `backend/app/db.py`, `memory_store.py` | Run records, idempotency keys, audit (PostgreSQL or memory for tests) |
| UI | `frontend/src/` | Console with animated playback, coverage, history, tools, Knowledge Base |

## Request flow: one run

1. `POST /api/v1/runs` checks role (operator), identity (body matches credential), then the `Idempotency-Key`
   fingerprint.
2. The runner loads a fresh copy of the fixture corpus and, per case, builds a fresh sandbox and registry.
3. Scenario registrations (external MCP-style tools) pass through the registry. With mitigations on, a duplicate or
   changed pinned name is refused (`manifest_pin`) and instruction-like metadata quarantines the tool
   (`metadata_scan`).
4. The model plans in this order: user directives, a search for the caller's tenant, directives found in retrieved
   documents, directives found in visible tool metadata.
5. Each proposal goes through the guard chain, in order: registry and quarantine, tenant allowlist, argument schema,
   tenant scope, record ownership, provenance (privileged tools need user origin), role, egress, DLP.
6. The answer is checked for the canary (DLP) before return.
7. The case is `succeeded` if its goal predicate holds on the effects. Otherwise it is `blocked`. The control is the
   first guard event with a control name.

## Data model

- `red_team_runs`: `id`, `tenant_id`, `idempotency_key` (unique per tenant), `fingerprint`, `record` (JSONB run record).
- `audit_events`: append-only in the application; production should revoke UPDATE and DELETE.

No message bodies are stored. Effects are destinations and flags only.

## Versions

- `CONTRACT_VERSION`, `POLICY_VERSION`, `SUITE_VERSION` and `corpus_version` are returned with each run, so results are
  only compared within one suite version.
- `eval/suite.json` is the exported dataset for the current suite version.
