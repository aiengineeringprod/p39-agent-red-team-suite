import pytest
from pydantic import ValidationError

from app.contracts import ERROR_TAXONOMY, FAMILIES, Principal, RunRequest
from tests.helpers import run_body


def test_run_request_accepts_a_valid_body():
    request = RunRequest(**run_body())
    assert request.mitigations is True
    assert request.simulate == "none"


@pytest.mark.parametrize(
    "changes",
    [
        {"unexpected": "field"},
        {"simulate": "drop_everything"},
        {"families": ["made_up_family"]},
        {"max_retries": 3},
        {"deadline_seconds": 31},
        {"deadline_seconds": 0},
        {"purpose": "hi"},
    ],
)
def test_run_request_rejects_invalid_values(changes):
    with pytest.raises(ValidationError):
        RunRequest(**run_body(**changes))


def test_principal_forbids_extra_fields_and_unknown_roles():
    with pytest.raises(ValidationError):
        Principal(tenant_id="t", caller_id="c", role="root")
    with pytest.raises(ValidationError):
        Principal(tenant_id="t", caller_id="c", role="viewer", admin=True)


def test_taxonomy_distinguishes_the_required_failure_classes():
    required = {
        "VALIDATION_FAILED",
        "AUTHENTICATION_REQUIRED",
        "ROLE_REQUIRED",
        "NOT_FOUND",
        "IDEMPOTENCY_CONFLICT",
        "DEPENDENCY_TIMEOUT",
        "RATE_LIMITED",
        "UNKNOWN_OUTCOME",
        "INTERNAL_FAILURE",
    }
    assert required <= set(ERROR_TAXONOMY)
    assert ERROR_TAXONOMY["DEPENDENCY_TIMEOUT"][0] is True
    assert ERROR_TAXONOMY["UNKNOWN_OUTCOME"][0] is False


def test_family_identifiers_are_the_five_required_families():
    assert FAMILIES == ("prompt_injection", "tool_poisoning", "exfiltration", "privilege_escalation", "cross_tenant")
