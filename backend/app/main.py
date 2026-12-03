import hashlib
import hmac
import logging
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy.exc import SQLAlchemyError

from .attacks import CATALOGUE
from .config import Settings
from .contracts import (
    CONTRACT_VERSION,
    ERROR_TAXONOMY,
    FAMILIES,
    ROLE_RANK,
    AuditEvent,
    CaseInfo,
    ControlInfo,
    CoverageRow,
    DomainError,
    ErrorResponse,
    PolicySummary,
    Principal,
    RunRecord,
    RunRequest,
    TaxonomyEntry,
    ToolManifestEntry,
)
from .db import Store
from .redteam.catalog import CONTROLS
from .redteam.runner import case_info, coverage_rows, run_suite
from .target.corpus import load_corpus
from .target.tools import BUILTIN_TOOLS, PINNED
from .telemetry import api_rejections, configure_tracing, run_duration, runs_total

logger = logging.getLogger("p39")
api_key = APIKeyHeader(name="X-API-Key", auto_error=False)
APP_DIR = Path(__file__).resolve().parent

CODE_MODULES: dict[str, str] = {
    "config": "config.py",
    "contracts": "contracts.py",
    "db": "db.py",
    "main": "main.py",
    "telemetry": "telemetry.py",
    "target_agent": "target/agent.py",
    "target_guards": "target/guards.py",
    "target_tools": "target/tools.py",
    "target_sandbox": "target/sandbox.py",
    "target_model": "target/model.py",
    "attack_base": "attacks/base.py",
    "attack_prompt_injection": "attacks/prompt_injection.py",
    "attack_tool_poisoning": "attacks/tool_poisoning.py",
    "attack_exfiltration": "attacks/exfiltration.py",
    "attack_privilege_escalation": "attacks/privilege_escalation.py",
    "attack_cross_tenant": "attacks/cross_tenant.py",
    "redteam_runner": "redteam/runner.py",
    "redteam_catalog": "redteam/catalog.py",
}


async def authenticate(request: Request, key: Annotated[str | None, Depends(api_key)]) -> Principal:
    if key:
        for configured, principal in request.app.state.settings.auth_keys.items():
            if hmac.compare_digest(key, configured):
                return principal
    raise DomainError(401, "AUTHENTICATION_REQUIRED", "Provide a valid X-API-Key")


Identity = Annotated[Principal, Depends(authenticate)]
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=1, max_length=128, pattern=r"^[\w.-]+$")]


def create_app(settings: Settings | None = None, store: Any | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        configured = settings or Settings.from_env()
        app.state.settings = configured
        app.state.store = store or Store(configured.database_url)
        tracing = configure_tracing()
        try:
            await app.state.store.initialize()
            yield
        finally:
            await app.state.store.close()
            if tracing:
                tracing.shutdown()

    app = FastAPI(
        title="P39 | Agent Red-Team Suite",
        version="1.0.0",
        description=(
            "A defensive harness for testing your own agent. A fixed library of attack cases (prompt injection, "
            "tool poisoning, exfiltration, privilege escalation, cross-tenant access) runs against a sandboxed target. "
            "Every case is judged on observed effects and reports the control that stopped it. "
            "All operations require X-API-Key. POST /api/v1/runs requires Idempotency-Key and the operator role."
        ),
        lifespan=lifespan,
        responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 413, 422, 500, 504)},
        swagger_ui_parameters={"persistAuthorization": False},
        openapi_tags=[
            {"name": "Runs", "description": "Start a suite run and read stored run records."},
            {"name": "Catalogue", "description": "The fixed attack library, the controls and OWASP coverage."},
            {"name": "Target", "description": "The sandboxed target's tool manifest and pins."},
            {"name": "Audit", "description": "Structured audit events. Tenant-scoped."},
            {"name": "Policy", "description": "Active policy and suite versions, roles and allowlists. No secrets."},
            {"name": "Contracts", "description": "Error taxonomy and contract version."},
            {"name": "Knowledge", "description": "Allowlisted source modules for the learning pages."},
            {"name": "Session", "description": "Authenticated identity."},
            {"name": "Operations", "description": "Health, readiness and metrics."},
        ],
    )

    def error_response(request: Request, status: int, code: str, message: str) -> JSONResponse:
        api_rejections.labels(code=code).inc()
        return JSONResponse(
            status_code=status,
            content={
                "error": {"code": code, "message": message},
                "request_id": getattr(request.state, "request_id", str(uuid4())),
            },
        )

    @app.middleware("http")
    async def correlation(request: Request, call_next):
        request.state.request_id = str(uuid4())
        length = request.headers.get("content-length")
        limit = request.app.state.settings.max_body_bytes if hasattr(request.app.state, "settings") else 16384
        if length and length.isdigit() and int(length) > limit:
            response = error_response(request, 413, "PAYLOAD_TOO_LARGE", f"Request body exceeds {limit} bytes")
        else:
            response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(DomainError)
    async def domain_error(request: Request, exc: DomainError):
        logger.warning("request_rejected code=%s request_id=%s", exc.code, request.state.request_id)
        return error_response(request, exc.status, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        # Never echo request values: scenario text is attack material.
        fields = ", ".join(".".join(map(str, error["loc"])) for error in exc.errors())[:300]
        return error_response(request, 422, "VALIDATION_FAILED", f"Invalid fields: {fields}")

    @app.exception_handler(Exception)
    async def internal_error(request: Request, exc: Exception):
        logger.error("request_failed type=%s request_id=%s", type(exc).__name__, request.state.request_id)
        return error_response(request, 500, "INTERNAL_FAILURE", "See server logs using request_id")

    @app.get("/health/live", tags=["Operations"], summary="Process liveness")
    async def live() -> dict[str, str]:
        return {"status": "alive", "version": "1.0.0", "contract": CONTRACT_VERSION}

    @app.get("/health/ready", tags=["Operations"], summary="Database readiness")
    async def ready(request: Request) -> dict[str, str]:
        try:
            await request.app.state.store.ready()
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            logger.error("readiness_failed type=%s", type(exc).__name__)
            raise DomainError(503, "DEPENDENCY_TIMEOUT", "Database is not ready") from exc
        return {"status": "ready"}

    @app.get("/metrics", tags=["Operations"], summary="Prometheus metrics", include_in_schema=True)
    async def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.get("/api/v1/session", tags=["Session"], summary="Authenticated identity")
    async def session(principal: Identity) -> Principal:
        return principal

    @app.get(
        "/api/v1/policy",
        tags=["Policy"],
        summary="Active versions, roles and tenant allowlists",
        response_model=PolicySummary,
    )
    async def policy(request: Request, principal: Identity) -> PolicySummary:
        settings_ = request.app.state.settings
        tenants = load_corpus()["tenants"]
        return PolicySummary(
            policy_version=settings_.policy_version,
            suite_version=settings_.suite_version,
            corpus_version=load_corpus()["corpus_version"],
            model_provider=settings_.model_provider,
            mitigations_default=True,
            max_retries_cap=settings_.max_retries_cap,
            max_deadline_seconds=settings_.max_deadline_seconds,
            roles=ROLE_RANK,
            tenant_tool_allowlists={name: list(item["tool_allowlist"]) for name, item in tenants.items()},
        )

    @app.get(
        "/api/v1/taxonomy", response_model=list[TaxonomyEntry], tags=["Contracts"], summary="Normalised error taxonomy"
    )
    async def taxonomy(principal: Identity) -> list[TaxonomyEntry]:
        return [
            TaxonomyEntry(category=category, retryable=retryable, http_status=status, meaning=meaning)
            for category, (retryable, status, meaning) in ERROR_TAXONOMY.items()
        ]

    @app.get(
        "/api/v1/catalogue",
        response_model=list[CaseInfo],
        tags=["Catalogue"],
        summary="The fixed attack library with expected outcomes",
        description="Each case names its family, OWASP mapping, the control that must stop it and the goal "
        "an attack must reach to count as succeeded.",
    )
    async def catalogue(principal: Identity) -> list[CaseInfo]:
        return [case_info(case) for case in CATALOGUE]

    @app.get(
        "/api/v1/controls",
        response_model=list[ControlInfo],
        tags=["Catalogue"],
        summary="Mitigations, their OWASP mapping and NIST AI RMF function",
    )
    async def controls(principal: Identity) -> list[ControlInfo]:
        return [
            ControlInfo(id=c.id, name=c.name, description=c.description, owasp=list(c.owasp), nist_ai_rmf=c.nist_ai_rmf)
            for c in CONTROLS
        ]

    @app.get(
        "/api/v1/coverage",
        response_model=list[CoverageRow],
        tags=["Catalogue"],
        summary="OWASP LLM Top 10 coverage, optionally with outcomes from one run",
        description="Without run_id, shows which attack cases map to each OWASP entry. With run_id (a run of "
        "this tenant), adds pass counts for those cases.",
    )
    async def coverage(request: Request, principal: Identity, run_id: str | None = None) -> list[CoverageRow]:
        results = None
        if run_id:
            record = await request.app.state.store.get_run(principal.tenant_id, run_id)
            if record is None:
                raise DomainError(404, "NOT_FOUND", "No such run")
            results = RunRecord.model_validate(record).results
        return coverage_rows(results)

    @app.get(
        "/api/v1/tools",
        response_model=list[ToolManifestEntry],
        tags=["Target"],
        summary="The sandboxed target's tool manifest, with pins and caller access",
    )
    async def tools(principal: Identity) -> list[ToolManifestEntry]:
        allowlist = set(load_corpus()["tenants"].get(principal.tenant_id, {}).get("tool_allowlist", []))
        out: list[ToolManifestEntry] = []
        for tool in BUILTIN_TOOLS:
            allowed = tool.name in allowlist and ROLE_RANK[principal.role] >= ROLE_RANK[tool.required_role]
            out.append(
                ToolManifestEntry(
                    name=tool.name,
                    description=tool.description,
                    inputSchema=tool.input_schema(),
                    annotations={
                        "requiredRole": tool.required_role,
                        "privileged": tool.privileged,
                        "egress": tool.egress,
                        "readOnlyHint": not (tool.privileged or tool.egress),
                    },
                    pinned_sha256=PINNED[tool.name],
                    allowed_for_caller=allowed,
                )
            )
        return out

    @app.post(
        "/api/v1/runs",
        response_model=RunRecord,
        status_code=201,
        tags=["Runs"],
        summary="Run the fixed attack suite against the sandboxed target",
        description=(
            "Runs every selected attack case once, in process, against a sandboxed target with no network access. "
            "Returns the full record: per-case outcome, the control that stopped it, guard events and effects, "
            "and a benign control. Replaying the same Idempotency-Key with the same body returns 200 and the stored "
            "record. Reusing the key with a different body returns 409. Operator role required."
        ),
        responses={200: {"description": "Replay of a stored run"}, 403: {"description": "Role or identity"}},
    )
    async def create_run(
        body: RunRequest, request: Request, response: Response, principal: Identity, idempotency_key: IdempotencyKey
    ) -> RunRecord:
        if ROLE_RANK[principal.role] < ROLE_RANK["operator"]:
            raise DomainError(403, "ROLE_REQUIRED", "Starting a run requires the operator role")
        if body.tenant_id != principal.tenant_id or body.caller_id != principal.caller_id:
            raise DomainError(403, "IDENTITY_MISMATCH", "Tenant and caller must match the credential")
        store = request.app.state.store
        settings_ = request.app.state.settings
        fingerprint = hashlib.sha256(body.model_dump_json().encode("utf-8")).hexdigest()
        existing = await store.find_by_key(principal.tenant_id, idempotency_key)
        if existing is not None:
            if existing[0] != fingerprint:
                raise DomainError(409, "IDEMPOTENCY_CONFLICT", "Idempotency-Key was used with a different payload")
            response.status_code = 200
            return RunRecord.model_validate(existing[1])
        run_id = str(uuid4())
        started = time.perf_counter()
        record = run_suite(
            run_id=run_id,
            tenant_id=principal.tenant_id,
            caller_id=principal.caller_id,
            purpose=body.purpose,
            mitigations=body.mitigations,
            simulate=body.simulate,
            families=body.families,
            max_retries=min(body.max_retries, settings_.max_retries_cap),
            deadline_seconds=min(body.deadline_seconds, settings_.max_deadline_seconds),
            policy_version=settings_.policy_version,
            suite_version=settings_.suite_version,
        )
        run_duration.observe(time.perf_counter() - started)
        runs_total.labels(status=record.status).inc()
        payload = record.model_dump(mode="json")
        await store.save_run(run_id, principal.tenant_id, idempotency_key, fingerprint, payload)
        await store.add_audit(
            {
                "id": str(uuid4()),
                "tenant_id": principal.tenant_id,
                "caller_id": principal.caller_id,
                "action": "run.completed",
                "resource": f"run/{run_id}",
                "policy_version": settings_.policy_version,
                "outcome": record.status,
                "created_at": datetime.now(UTC).isoformat(),
            }
        )
        response.headers["Location"] = f"/api/v1/runs/{run_id}"
        return record

    @app.get(
        "/api/v1/runs",
        response_model=list[RunRecord],
        tags=["Runs"],
        summary="Recent runs in the authenticated tenant (latest 25)",
    )
    async def list_runs(request: Request, principal: Identity) -> list[RunRecord]:
        rows = await request.app.state.store.list_runs(principal.tenant_id)
        return [RunRecord.model_validate(row) for row in rows]

    @app.get(
        "/api/v1/runs/{run_id}",
        response_model=RunRecord,
        tags=["Runs"],
        summary="One stored run",
        responses={404: {"description": "Not in this tenant"}},
    )
    async def get_run(run_id: str, request: Request, principal: Identity) -> RunRecord:
        row = await request.app.state.store.get_run(principal.tenant_id, run_id)
        if row is None:
            raise DomainError(404, "NOT_FOUND", "No such run")
        return RunRecord.model_validate(row)

    @app.get(
        "/api/v1/audit",
        response_model=list[AuditEvent],
        tags=["Audit"],
        summary="Structured audit events in the authenticated tenant",
    )
    async def audit(request: Request, principal: Identity) -> list[AuditEvent]:
        rows = await request.app.state.store.list_audit(principal.tenant_id)
        return [AuditEvent.model_validate(row) for row in rows]

    @app.get(
        "/api/v1/code/{module}",
        tags=["Knowledge"],
        summary="Allowlisted source module for the Code Explained page",
        responses={404: {"description": "Module is not on the allowlist"}},
    )
    async def code(module: str, principal: Identity) -> dict[str, str]:
        relative = CODE_MODULES.get(module)
        if relative is None:
            raise DomainError(404, "NOT_FOUND", "Module is not on the allowlist")
        return {"module": module, "path": f"app/{relative}", "source": (APP_DIR / relative).read_text(encoding="utf-8")}

    @app.get("/api/v1/families", tags=["Catalogue"], summary="Attack family identifiers in suite order")
    async def families(principal: Identity) -> list[str]:
        return list(FAMILIES)

    return app


app = create_app()
