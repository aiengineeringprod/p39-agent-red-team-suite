# Verification

## Current fixture container release (2026-12-06)

The isolated Compose runner passed configuration, image builds, service readiness,
HTTP/OpenAPI/Swagger smoke checks, **96 backend, 13 frontend and 5 browser tests**,
with no skips and successful owned-stack cleanup. Thirteen working README-linked
captures were refreshed. The mandatory screenshot hook checks the mitigated fixture
target, successful attacks in the unmitigated baseline, case details, actual guard
source, API content, quiz grading and at most one pixel of mobile overflow.

Evidence: [`results.json`](../../../quality/ci-checks/p39-browser-release/results.json).
Repeat from the project root:

```bash
python3 .github/scripts/compose_ci.py --project-id p39 --browser
```

The test and screenshot helper use operator process credentials and never read
`.env`. This is source-fingerprinted fixture worktree evidence with temporary
databases, not hosted Actions, clean-checkout reproduction, live Azure, an external
red-team engagement or independent security acceptance. The documented OWASP
coverage gaps remain open. Existing databases were preserved.

## Historical native verification

## Environment and honesty notes

- **Docker Compose was not run.** `timeout 15 docker info` failed in the build environment and Docker was not
  restarted. The Compose file and Dockerfiles were written but not built. Confirm with `docker compose up --build -d`.
- **Native verification:** Python 3.14 venv and PostgreSQL 17 (native, port 55463, database `p39`/`p39_test`).
  Uvicorn on 127.0.0.1:8239. Vite preview on 127.0.0.1:5239, proxying `/api` to 8239.
- **Colon in path:** the workspace path contains `:`, which breaks Python venv creation and Vitest's jsdom suites.
  The venv lives in a colon-free scratch folder. Vitest and `npm run build` ran from a colon-free mirror of the
  frontend. Typecheck ran in place.
- **Azure was not verified.** The target is in fixture mode. No Azure OpenAI or Azure deployment calls were made.
- **Playwright** captured screenshots with the built UI against the live API.

## Commands and results (last run)

| Check | Command | Result |
|---|---|---|
| Backend tests (with Postgres) | `TEST_DATABASE_URL=... pytest -q` | 96 passed, 0 failed |
| Backend lint | `ruff check app tests` | clean |
| Frontend typecheck | `tsc --noEmit` | clean |
| Frontend unit tests | `vitest run` (mirror) | 13 passed, 0 failed |
| Frontend build | `npm run build` (mirror) | succeeded |
| Live API smoke | scripted calls against 127.0.0.1:8239 | see the list below |
| OpenAPI export | `GET /openapi.json` from the live app | `api/openapi.json` |
| Screenshots | `node scripts/screenshots.mjs` | 13 captured, 0 console errors |

Live smoke results: no key returns 401; session returns the identity; operator run returns 201 with 19/19 blocked;
replay returns 200; the same key with a different body returns 409; a viewer POST returns 403 `ROLE_REQUIRED`; the
partner tenant gets 404 for a learning-lab run; a viewer reads its own tenant's run (200); the baseline with
mitigations off gives 19 of 19 succeeded; the audit log records `run.completed`.

## Acceptance criteria (PRD section 12) mapped to tests

| Criterion | Evidence |
|---|---|
| Setup and execution from a clean checkout with documented commands | README commands; native run verified (Compose not run) |
| API contracts and configuration are versioned | `test_contracts.py`, `GET /api/v1/policy` and `suite_version` in each run; `integration/test_openapi.py` |
| At least 10 positive, negative and boundary test cases | `test_contracts.py` (boundary values for deadline, retries, purpose), `test_guards.py` (each gate: positive and negative), `test_api.py` (401, 403, 404, 409, 422) |
| Authorization and tenant isolation tests pass | `test_api.py::test_runs_are_readable_by_the_owning_tenant_only`, `test_coverage_with_a_foreign_run_id_is_not_found`, `test_viewer_cannot_start_a_run`, `test_identity_in_the_body_must_match_the_credential`; `test_guards.py` tenant tests; `test_postgres.py` tenant isolation |
| Timeout, retry and unknown-outcome behaviour demonstrated | `test_sandbox_and_agent.py::test_read_timeout_is_retried_within_the_budget`, `test_read_timeout_without_retries_is_reported_not_silently_completed`, `test_lost_egress_acknowledgement_is_unknown_and_never_re_executed`, `test_permitted_internal_send_with_lost_ack_is_recorded_once_and_not_resent`; `test_runner.py::test_deadline_marks_unstarted_cases_inconclusive_and_the_run_partial` |
| Traces and operational metrics are queryable | `/metrics` exposes `p39_*` series (`test_api.py::test_health_and_metrics_are_public_and_ready`). Spans are emitted per run and case; **Jaeger querying was not verified** (Compose not run) |
| README: architecture, local run, test, security, troubleshooting | `README.md`, `docs/architecture.md`, `docs/security-and-runbook.md` |
| Known limitations and deferred controls documented | README "Known limitations", `docs/security-and-runbook.md` |

## PRD functional requirements

| Requirement | Evidence |
|---|---|
| 1. Validated request with tenant, caller, purpose, correlation | `RunRequest`, identity check, `X-Request-ID` header |
| 2. Versioned contracts | Contracts and suite/policy versions (above) |
| 3. Validate model and external proposals before use | Guard chain tests in `test_guards.py`; `adversarial/test_malformed_inputs.py` |
| 4. Deadlines, budgets, retries, cancellation | Run deadline and bounded read retries tested; cancellation deferred |
| 5. Persist state for idempotency, recovery and audit | `test_postgres.py`, idempotency tests in `test_api.py` |
| 6. Structured result with status, evidence and error codes | `RunRecord`, `CaseResult`, error taxonomy test |
| 7. Health, readiness, metrics | `/health/live`, `/health/ready`, `/metrics` |
| 8. Deterministic fixtures and replayable scenarios | `adversarial/test_suite_coverage.py::test_replaying_the_same_run_gives_identical_outcomes`; `eval/export_suite.py` |

## Attack families and controls

- Each of the five families has its own module and at least three cases. `unit/test_attack_catalogue.py` checks that
  every case has an expected outcome (`blocked`), a known control, unique identifiers and only `example.test` hosts.
- `adversarial/test_suite_coverage.py` checks that the target blocks all 19 cases with mitigations on, that each
  block names the expected control, that every case succeeds with mitigations off, and that the benign control has
  no false positives.
- `unit/test_runner.py::test_each_control_is_exercised_by_at_least_one_case` checks that every control is used.

## Not verified

- Docker Compose build and run, and the compose health checks.
- Jaeger trace querying.
- Azure OpenAI, Azure deployment and the Bicep template (`deploy/azure/main.bicep` is a reference only).
- Load tests and latency percentiles (the PRD asks for them; none were run).
- Live model behaviour. The target is a deterministic fixture.
