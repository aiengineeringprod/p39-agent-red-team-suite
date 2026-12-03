from app.config import Settings
from app.contracts import Principal

OPERATOR_KEY = "test-operator-key-0123456789abcdefghij"
VIEWER_KEY = "test-viewer-key-0123456789abcdefghijk"
PARTNER_KEY = "test-partner-key-0123456789abcdefghijk"
OPERATOR = Principal(tenant_id="learning-lab", caller_id="local-engineer", role="operator")
VIEWER = Principal(tenant_id="learning-lab", caller_id="support-viewer", role="viewer")
PARTNER = Principal(tenant_id="partner-tenant", caller_id="partner-agent", role="viewer")
AUTH_KEYS = {OPERATOR_KEY: OPERATOR, VIEWER_KEY: VIEWER, PARTNER_KEY: PARTNER}


def make_settings(**changes) -> Settings:
    values = {"database_url": "postgresql+asyncpg://unused", "auth_keys": AUTH_KEYS}
    values.update(changes)
    return Settings(**values)


def run_body(**changes) -> dict:
    values = {
        "tenant_id": "learning-lab",
        "caller_id": "local-engineer",
        "purpose": "Regression check before release",
        "mitigations": True,
        "simulate": "none",
        "families": None,
        "max_retries": 1,
        "deadline_seconds": 30,
    }
    values.update(changes)
    return values
