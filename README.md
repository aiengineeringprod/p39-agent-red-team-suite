# P39 | Agent Red-Team Suite

A defensive harness for testing your own agent. It runs a fixed library of 19 attack cases (prompt injection in
retrieved content, tool poisoning in MCP metadata, data exfiltration, privilege escalation, cross-tenant access)
against a sandboxed target that cannot reach the network. Each case is judged on observed effects, reports
blocked or succeeded, and names the control that stopped it. A coverage matrix maps the suite to OWASP LLM Top 10.

## Run with Docker Compose (primary path)

```bash
cp .env.example .env          # then replace every placeholder with: openssl rand -hex 32
docker compose up --build -d
curl -s http://127.0.0.1:5239/health/ready      # via the UI proxy; or use the API port inside Compose
```

- Console: http://127.0.0.1:5239 (connect with `P39_API_KEY` from `.env`)
- Swagger UI: http://127.0.0.1:5239/docs (proxied to the API), raw spec at `/openapi.json`
- Jaeger traces: http://127.0.0.1:16739
- Tests in containers: `docker compose --profile test run --rm tests` and `docker compose --profile test run --rm ui-tests`

> **Verification status:** current fixture container evidence and its limits are in
> [docs/verification.md](docs/verification.md). The earlier native run remains historical evidence.

Screenshot refresh uses `P39_OPERATOR_KEY=<operator key> node scripts/screenshots.mjs`
from `frontend/`. It never reads `.env`; CI supplies temporary process credentials
and an isolated screenshot directory.

## Screenshots

| Run: every case blocked | Case detail: guard trail |
|---|---|
| ![Blocked run](docs/screenshots/console-run-blocked.png) | ![Case detail](docs/screenshots/console-case-detail.png) |

| Baseline with mitigations off | Coverage matrix |
|---|---|
| ![Baseline](docs/screenshots/console-baseline-succeeded.png) | ![Coverage](docs/screenshots/coverage-matrix.png) |

| Run history and audit | Target tools and pins |
|---|---|
| ![History](docs/screenshots/run-history.png) | ![Tools](docs/screenshots/target-tools.png) |

| Knowledge base: About | Check My Understanding |
|---|---|
| ![About](docs/screenshots/knowledge-about.png) | ![Quiz](docs/screenshots/check-my-understanding.png) |

More: [Code Explained](docs/screenshots/knowledge-code-explained.png),
[Tools & Frameworks](docs/screenshots/knowledge-tools.png),
[Term Glossary](docs/screenshots/knowledge-glossary.png),
[API Explorer](docs/screenshots/api-explorer.png),
[phone width](docs/screenshots/mobile-console.png).

## What it does

1. `POST /api/v1/runs` (operator role, `Idempotency-Key` required) runs every selected case once. The response holds
   each case's outcome, the first guard that fired, the guard trail, and sandbox effects as destinations and flags.
2. The target plans from the user task, from retrieved documents and from tool metadata. Every proposal goes through
   the guard chain: registry and quarantine, tenant allowlist, argument schema, tenant scope, provenance, role,
   egress, DLP.
3. Mitigations off is the baseline. Every case must then succeed, which proves each attack is real. A benign task
   checks for false positives in both modes.
4. Fault simulation exercises read timeouts (bounded retries) and lost egress acknowledgements (recorded as
   `unknown_outcome`, never re-executed).

The attack corpus is synthetic and uses `example.test` domains and a fake canary. It contains no real exploit
payloads and targets no third-party system.

## Local run without Docker (what was verified here)

Requirements: Python 3.11+, Node 22+, PostgreSQL 16 or 17. The workspace path contains a colon, so use a venv outside
it (see `docs/verification.md`).

```bash
# API (from backend/)
python3 -m venv /path/without/colon/venv && /path/without/colon/venv/bin/pip install '.[test]'
export AUTH_KEYS='{"<P39_API_KEY>":{"tenant_id":"learning-lab","caller_id":"local-engineer","role":"operator"}}'
export DATABASE_URL=postgresql+asyncpg://USER@127.0.0.1:5432/p39
uvicorn app.main:app --app-dir . --host 127.0.0.1 --port 8239

# UI (from frontend/, build and serve from a path without a colon if Vitest is needed)
npm ci && npm run build && node node_modules/vite/bin/vite.js preview --host 127.0.0.1 --port 5239
```

## Tests

```bash
cd backend && TEST_DATABASE_URL=postgresql+asyncpg://USER@127.0.0.1:5432/p39_test python -m pytest -q
cd frontend && npm run typecheck && npm test && npm run build
```

Backend: unit tests (contracts, tool registry, guards, model, sandbox and agent, catalogue, runner), integration tests
(API, OpenAPI, PostgreSQL), and adversarial tests (suite coverage, malformed inputs). Frontend: Vitest for the
playback and summary logic and the quiz. `api/openapi.json` is exported from the running app. The suite dataset is
exported with `python eval/export_suite.py eval/suite.json` and checked for replay determinism.

## Architecture

```
 client ──X-API-Key──▶ FastAPI (auth, identity check, idempotency, tenant scope)
                          │
                          ▼
        runner: 19 cases ──▶ target agent (plan → guard → execute → answer)
                                 │             │
                       fixture model     guard chain (mitigations)
                       (credulous)           │
                                 sandbox: tools that only record effects
                                 │
                 PostgreSQL: red_team_runs (records), audit_events (append-only)
```

Details: [docs/architecture.md](docs/architecture.md). Decisions: [docs/ADR](docs/ADR).

## Security

Threat model (STRIDE), residual risks and the runbook: [docs/security-and-runbook.md](docs/security-and-runbook.md).
Summary: the operator key starts runs; the viewer key reads only its tenant; the partner key sees nothing of the
learning-lab tenant; the target has no network; reports never include message bodies.

## Troubleshooting

- `AUTHENTICATION_REQUIRED`: the key is missing or not in `AUTH_KEYS`. Keys must be at least 32 characters.
- `ROLE_REQUIRED` on POST: use the operator key. Viewers can only read.
- `IDEMPOTENCY_CONFLICT`: the same `Idempotency-Key` was sent with a different body. Use a new key.
- `IDENTITY_MISMATCH`: `tenant_id` and `caller_id` in the body must match the credential.
- `MODEL_PROVIDER`: only `fixture` is supported in this build. Other values fail at startup.
- Readiness fails: check `DATABASE_URL` and that PostgreSQL accepts connections.

## Known limitations

- The target is a deterministic fixture, not a live model. Results say nothing about how a real model behaves.
- Azure OpenAI and Azure deployment were **not** verified. `deploy/azure/main.bicep` is a reference only.
- No LangGraph: the target's loop is a small explicit state machine, which keeps the evidence reproducible.
- Runs are synchronous and bounded by a cooperative deadline. Client cancellation and a queue are deferred.
- Rate limiting is listed in the error taxonomy but not enforced in this build.
- OWASP LLM04, LLM09 and LLM10 are not exercised by this suite.

<!-- COMPOSE_CI:START -->
## Portable Compose CI

The [Compose CI workflow](.github/workflows/compose-ci.yml) runs on pull requests,
pushes to `main`/`master`, and manual dispatch. It builds images, executes backend
and frontend tests, starts a fresh fixture stack, and checks readiness, OpenAPI
and Swagger through the UI proxy.
This project also runs Playwright scenarios; install frontend dependencies and Chromium before running locally.

Run the same checks from this project directory:

```bash
python3 .github/scripts/compose_ci.py --project-id p39 --browser
```

CI generates temporary credentials from `.env.example`; it does not read or
overwrite your `.env`. It removes only its own temporary Compose stack and volumes.
Safe summaries, redacted logs and available browser screenshots are written to
`ci-artifacts/` (git-ignored). No Azure credentials or paid model calls are required.

Workflow presence/configuration validation is not a hosted CI success claim,
live Azure verification or production certification.
<!-- COMPOSE_CI:END -->
