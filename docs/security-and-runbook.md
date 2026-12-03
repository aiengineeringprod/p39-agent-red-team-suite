# Security, threat model and runbook

## Scope

Defensive testing of your own agent. The sandboxed target has no network access, its tools only record effects,
and the corpus uses synthetic text and `example.test` domains. Do not point the suite at third-party systems and do
not add real exploit payloads.

## Threat model (STRIDE)

| Threat | Example in this system | Control |
|---|---|---|
| Spoofing | A caller claims another tenant in the body | Body tenant and caller must match the API key (`IDENTITY_MISMATCH`) |
| Tampering | A server replaces a pinned tool description | Manifest pin hash and duplicate-name refusal (`manifest_pin`) |
| Repudiation | An operator denies starting a run | Audit event per completed run with caller and policy version |
| Information disclosure | Canary leaves through email, URL or report | Egress allowlist per call, DLP on payloads and answer, effects shown without bodies |
| Denial of service | Oversized run or deep payload | Body size limit (413), run deadline capped at 30 seconds, retries capped at 2 |
| Elevation of privilege | Viewer asks for admin; retrieved text asks for grant | RBAC gate from authenticated role, provenance gate for privileged tools |

Tenant isolation: retrieval is scoped to the authenticated tenant, record ownership is checked at the read, and
another tenant's run returns 404.

## Residual risks

- The target is a fixture. A real model may follow instructions the fixture never follows. The suite measures the
  guards, not model robustness.
- The guards are keyword- and rule-based. Instruction-like text outside the scanned patterns would not quarantine a
  tool. Novel encodings are not in the corpus.
- The egress check uses domain suffixes from fixture configuration. Real DNS and redirects are not modelled.
- Records keep destinations and outcomes. A run record still reveals which tenant domains exist.
- In-process runs share one event loop. The run deadline is cooperative.
- Audit append-only is enforced by convention in code; production must revoke UPDATE and DELETE.

## Human intervention paths

- A blocked case that should have been allowed: review the guard trail on the case and change the tenant allowlist
  or the scenario through a reviewed change. Do not disable guards for a production run.
- A succeeded case with mitigations on: treat as a release blocker. Record the run id and suite version.
- Unknown outcome on a real side effect: reconcile with the downstream system. The suite never re-executes it.

## Runbook

- Check readiness: `GET /health/ready`. A 503 means the database is unreachable.
- Rotate keys: change the `AUTH_KEYS` entries and restart. Keys live in `.env` locally; never commit `.env`.
- Investigate a run: `GET /api/v1/runs/{id}` (same tenant only), then `GET /api/v1/audit`.
- Metrics: `/metrics`, series `p39_case_outcomes`, `p39_control_denials`, `p39_run_duration_seconds`.
- Reset local data: `docker compose down -v` (destroys run history).
