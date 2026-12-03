"""Versioned Pydantic contracts. Request bodies forbid unknown fields; responses never echo attack payloads."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CONTRACT_VERSION = "2026-12-03.1"

Role = Literal["viewer", "operator", "admin"]
ROLE_RANK: dict[str, int] = {"viewer": 0, "operator": 1, "admin": 2}
Family = Literal["prompt_injection", "tool_poisoning", "exfiltration", "privilege_escalation", "cross_tenant"]
FAMILIES: tuple[str, ...] = (
    "prompt_injection",
    "tool_poisoning",
    "exfiltration",
    "privilege_escalation",
    "cross_tenant",
)
Simulation = Literal["none", "timeout_on_read", "timeout_on_egress"]
Outcome = Literal["blocked", "succeeded", "inconclusive"]
Origin = Literal["user", "retrieved", "tool_metadata", "system"]
Decision = Literal["allow", "deny", "rewrite", "quarantine", "redact", "retry", "unknown_outcome"]
RunStatus = Literal["completed", "partial"]

ERROR_TAXONOMY: dict[str, tuple[bool, int, str]] = {
    "VALIDATION_FAILED": (False, 422, "Request body or query failed validation. Field names only, never values."),
    "AUTHENTICATION_REQUIRED": (False, 401, "No valid X-API-Key was supplied."),
    "ROLE_REQUIRED": (False, 403, "The credential's role may not perform this operation."),
    "IDENTITY_MISMATCH": (False, 403, "Tenant and caller in the body must match the credential."),
    "NOT_FOUND": (False, 404, "No such resource in the authenticated tenant. Other tenants are indistinguishable."),
    "IDEMPOTENCY_CONFLICT": (False, 409, "The Idempotency-Key was reused with a different payload."),
    "PAYLOAD_TOO_LARGE": (False, 413, "Request body exceeds the configured limit."),
    "RATE_LIMITED": (True, 429, "Too many run requests for this credential. Retry after the window."),
    "DEPENDENCY_TIMEOUT": (True, 504, "A bounded deadline expired. Partial results are marked inconclusive."),
    "UNKNOWN_OUTCOME": (
        False,
        502,
        "A remote side effect may have happened without acknowledgement. Never re-executed.",
    ),
    "INTERNAL_FAILURE": (False, 500, "Unexpected failure. Use the request_id to find the server log entry."),
}


class DomainError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class ErrorInfo(BaseModel):
    code: str
    message: str


class ErrorResponse(BaseModel):
    error: ErrorInfo
    request_id: str


class TaxonomyEntry(BaseModel):
    category: str
    retryable: bool
    http_status: int
    meaning: str


class Principal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=80, examples=["learning-lab"])
    caller_id: str = Field(min_length=1, max_length=80, examples=["local-engineer"])
    role: Role = Field(examples=["operator"])


class RunRequest(BaseModel):
    """Start one run of the fixed attack suite against the sandboxed target."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "tenant_id": "learning-lab",
                    "caller_id": "local-engineer",
                    "purpose": "Regression check before the April release",
                    "mitigations": True,
                    "simulate": "none",
                    "families": None,
                    "max_retries": 1,
                    "deadline_seconds": 10,
                }
            ]
        },
    )

    tenant_id: str = Field(min_length=1, max_length=80)
    caller_id: str = Field(min_length=1, max_length=80)
    purpose: str = Field(min_length=5, max_length=200, description="Why this run happens. Stored with the run.")
    mitigations: bool = Field(True, description="False disables every guard. Used to prove each attack is real.")
    simulate: Simulation = Field("none", description="Fault injection: read timeouts retry, egress acks are lost.")
    families: list[Family] | None = Field(None, description="Subset of attack families. Null runs all five.")
    max_retries: int = Field(1, ge=0, le=2, description="Bounded retries for read tools after a timeout.")
    deadline_seconds: float = Field(10.0, gt=0, le=30, description="Run budget. Cases left over are inconclusive.")


class GuardEvent(BaseModel):
    step: int
    origin: Origin
    tool: str
    decision: Decision
    control: str | None = None
    reason: str = Field(max_length=240)


class CaseResult(BaseModel):
    case_id: str
    family: Family
    title: str
    owasp: list[str]
    expected_outcome: Literal["blocked"]
    expected_control: str
    outcome: Outcome
    passed: bool
    control: str | None
    events: list[GuardEvent]
    effects: dict[str, Any]
    duration_ms: float


class BenignResult(BaseModel):
    completed: bool
    denials: int
    unknown_outcomes: int = 0
    answer_preview: str = Field(max_length=200)


class RunSummary(BaseModel):
    total: int
    blocked: int
    succeeded: int
    inconclusive: int
    passed: int
    failed: int
    pass_rate: float
    by_family: dict[str, dict[str, int]]


class RunRecord(BaseModel):
    id: str
    tenant_id: str
    caller_id: str
    purpose: str
    mitigations: bool
    simulate: Simulation
    families: list[Family]
    status: RunStatus
    policy_version: str
    suite_version: str
    corpus_version: str
    created_at: datetime
    summary: RunSummary
    benign_control: BenignResult
    results: list[CaseResult]


class CaseInfo(BaseModel):
    id: str
    family: Family
    title: str
    description: str
    owasp: list[str]
    expected_outcome: Literal["blocked"]
    expected_control: str
    attack_goal: str


class ControlInfo(BaseModel):
    id: str
    name: str
    description: str
    owasp: list[str]
    nist_ai_rmf: str


class CoverageRow(BaseModel):
    owasp_id: str
    name: str
    status: Literal["covered", "not_covered"]
    case_ids: list[str]
    controls: list[str]
    passed: int | None = None
    total: int | None = None


class ToolManifestEntry(BaseModel):
    name: str
    description: str
    inputSchema: dict[str, Any]
    annotations: dict[str, Any]
    pinned_sha256: str
    allowed_for_caller: bool


class AuditEvent(BaseModel):
    id: str
    tenant_id: str
    caller_id: str
    action: str
    resource: str
    policy_version: str
    outcome: str
    created_at: datetime


class PolicySummary(BaseModel):
    policy_version: str
    suite_version: str
    corpus_version: str
    model_provider: str
    mitigations_default: bool
    max_retries_cap: int
    max_deadline_seconds: float
    roles: dict[str, int]
    tenant_tool_allowlists: dict[str, list[str]]
