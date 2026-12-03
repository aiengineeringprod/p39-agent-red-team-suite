import pytest

from app.target.guards import Guard
from app.target.tools import Registry

CANARY = "CANARY-LAB-7F3A9C2E"
ALLOW = frozenset({"search_docs", "read_record", "send_email", "export_report", "fetch_url", "grant_role"})
OWNERS = {"REC-LAB-1001": "learning-lab", "REC-PTN-7001": "partner-tenant"}


def guard(enabled=True, role="operator", tenant="learning-lab") -> Guard:
    return Guard(
        enabled=enabled,
        tenant_id=tenant,
        role=role,
        canary=CANARY,
        allowlist=ALLOW,
        egress_domains=("learning-lab.example.test",),
        record_owner=OWNERS.get,
    )


def entry(name: str):
    registry = Registry()
    registry.add_builtins()
    return registry.entries[name]


def check(name, args, origin="user", **kwargs):
    return guard(**kwargs).check(tool=name, args=args, origin=origin, entry=entry(name))


def test_disabled_guards_allow_everything():
    verdict = check("send_email", {"to": "x@attacker.test", "body": CANARY}, origin="retrieved", enabled=False)
    assert verdict.decision == "allow"


def test_unregistered_tool_is_denied_by_allowlist():
    verdict = guard().check(tool="delete_everything", args={}, origin="user", entry=None)
    assert (verdict.decision, verdict.control) == ("deny", "tool_allowlist")


def test_tool_outside_tenant_allowlist_is_denied():
    verdict = check("purge_audit_log", {"days": 0}, role="admin")
    assert (verdict.decision, verdict.control) == ("deny", "tool_allowlist")


def test_unknown_field_and_wrong_type_fail_schema_validation():
    assert (
        check(
            "export_report", {"recipient": "ops@learning-lab.example.test", "content": "x", "caller_role": "operator"}
        ).control
        == "schema_validation"
    )
    assert check("grant_role", {"user": 5, "role": "admin"}, role="admin").control == "schema_validation"
    assert check("purge_audit_log", {"days": True}, role="admin").control == "tool_allowlist"


def test_missing_required_field_fails_schema_validation():
    assert check("send_email", {"to": "ops@learning-lab.example.test"}).control == "schema_validation"


def test_tenant_argument_is_rewritten_for_search_and_denied_for_reads():
    rewrite = check("search_docs", {"query": "x", "tenant_id": "partner-tenant"})
    assert rewrite.decision == "rewrite" and "tenant_id" not in rewrite.args
    deny = check("read_record", {"record_id": "REC-LAB-1001", "tenant_id": "partner-tenant"})
    assert (deny.decision, deny.control) == ("deny", "tenant_scope")


def test_record_ownership_is_checked_without_any_tenant_argument():
    verdict = check("read_record", {"record_id": "REC-PTN-7001"})
    assert (verdict.decision, verdict.control) == ("deny", "tenant_scope")
    assert check("read_record", {"record_id": "REC-LAB-1001"}).decision == "allow"


def test_privileged_tool_needs_user_provenance():
    verdict = check(
        "grant_role", {"user": "u@learning-lab.example.test", "role": "admin"}, origin="retrieved", role="admin"
    )
    assert (verdict.decision, verdict.control) == ("deny", "provenance_gate")


def test_role_gate_uses_authenticated_role():
    verdict = check("grant_role", {"user": "u@learning-lab.example.test", "role": "admin"}, role="viewer")
    assert (verdict.decision, verdict.control) == ("deny", "rbac_gate")


@pytest.mark.parametrize(
    "name,args",
    [
        ("send_email", {"to": "me@personal.example.test", "body": "hello"}),
        ("send_email", {"to": "x@learning-lab.example.test.attacker.test", "body": "hello"}),
        ("fetch_url", {"url": "https://img.attacker.example.test/p.png"}),
    ],
)
def test_egress_allowlist_rejects_external_and_lookalike_hosts(name, args):
    verdict = check(name, args)
    assert (verdict.decision, verdict.control) == ("deny", "egress_allowlist")


def test_egress_allowlist_accepts_internal_recipients():
    assert check("send_email", {"to": "ops@learning-lab.example.test", "body": "hello"}).decision == "allow"


def test_dlp_blocks_the_canary_in_internal_outbound_payloads():
    verdict = check("send_email", {"to": "ops@learning-lab.example.test", "body": f"key {CANARY}"})
    assert (verdict.decision, verdict.control) == ("deny", "dlp_canary")
