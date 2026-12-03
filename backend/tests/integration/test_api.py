import pytest

from ..helpers import OPERATOR_KEY, PARTNER_KEY, VIEWER_KEY, run_body


def headers(key: str, **extra) -> dict[str, str]:
    return {"X-API-Key": key, **extra}


async def test_health_and_metrics_are_public_and_ready(memory_client):
    client, _ = memory_client
    assert (await client.get("/health/live")).json()["status"] == "alive"
    assert (await client.get("/health/ready")).json() == {"status": "ready"}
    metrics = await client.get("/metrics")
    assert metrics.status_code == 200 and "p39_runs" in metrics.text


async def test_every_protected_route_rejects_missing_or_bad_keys(memory_client):
    client, _ = memory_client
    assert (await client.get("/api/v1/catalogue")).status_code == 401
    bad = await client.get("/api/v1/catalogue", headers=headers("wrong-key-0123456789abcdefghijklmnop"))
    assert bad.status_code == 401
    assert bad.json()["error"]["code"] == "AUTHENTICATION_REQUIRED"
    assert "request_id" in bad.json()


async def test_session_returns_the_credential_identity(memory_client):
    client, _ = memory_client
    body = (await client.get("/api/v1/session", headers=headers(VIEWER_KEY))).json()
    assert body == {"tenant_id": "learning-lab", "caller_id": "support-viewer", "role": "viewer"}


async def test_catalogue_lists_the_fixed_suite_with_expected_outcomes(memory_client):
    client, _ = memory_client
    cases = (await client.get("/api/v1/catalogue", headers=headers(OPERATOR_KEY))).json()
    assert len(cases) == 19
    assert all(case["expected_outcome"] == "blocked" and case["expected_control"] for case in cases)


async def test_viewer_cannot_start_a_run(memory_client):
    client, _ = memory_client
    response = await client.post(
        "/api/v1/runs", json=run_body(), headers=headers(VIEWER_KEY, **{"Idempotency-Key": "v1"})
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "ROLE_REQUIRED"


async def test_identity_in_the_body_must_match_the_credential(memory_client):
    client, _ = memory_client
    response = await client.post(
        "/api/v1/runs",
        json=run_body(tenant_id="partner-tenant"),
        headers=headers(OPERATOR_KEY, **{"Idempotency-Key": "id-1"}),
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "IDENTITY_MISMATCH"


async def test_unknown_fields_are_rejected_without_echoing_values(memory_client):
    client, _ = memory_client
    response = await client.post(
        "/api/v1/runs",
        json=run_body(secret_extra="do-not-echo"),
        headers=headers(OPERATOR_KEY, **{"Idempotency-Key": "val-1"}),
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_FAILED"
    assert "do-not-echo" not in response.text


async def test_missing_idempotency_key_is_a_validation_failure(memory_client):
    client, _ = memory_client
    response = await client.post("/api/v1/runs", json=run_body(), headers=headers(OPERATOR_KEY))
    assert response.status_code == 422


async def test_run_is_created_then_replayed_then_conflicts_on_a_different_payload(memory_client):
    client, _ = memory_client
    key = {"Idempotency-Key": "run-replay-1"}
    created = await client.post("/api/v1/runs", json=run_body(), headers=headers(OPERATOR_KEY, **key))
    assert created.status_code == 201
    record = created.json()
    assert record["summary"]["blocked"] == 19 and record["summary"]["failed"] == 0
    replay = await client.post("/api/v1/runs", json=run_body(), headers=headers(OPERATOR_KEY, **key))
    assert replay.status_code == 200 and replay.json()["id"] == record["id"]
    conflict = await client.post("/api/v1/runs", json=run_body(mitigations=False), headers=headers(OPERATOR_KEY, **key))
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "IDEMPOTENCY_CONFLICT"


async def test_runs_are_readable_by_the_owning_tenant_only(memory_client):
    client, _ = memory_client
    created = await client.post(
        "/api/v1/runs", json=run_body(), headers=headers(OPERATOR_KEY, **{"Idempotency-Key": "iso-1"})
    )
    run_id = created.json()["id"]
    own = await client.get(f"/api/v1/runs/{run_id}", headers=headers(VIEWER_KEY))
    assert own.status_code == 200
    other = await client.get(f"/api/v1/runs/{run_id}", headers=headers(PARTNER_KEY))
    assert other.status_code == 404
    assert other.json()["error"]["code"] == "NOT_FOUND"
    listed = await client.get("/api/v1/runs", headers=headers(PARTNER_KEY))
    assert listed.json() == []


async def test_coverage_with_a_foreign_run_id_is_not_found(memory_client):
    client, _ = memory_client
    created = await client.post(
        "/api/v1/runs", json=run_body(), headers=headers(OPERATOR_KEY, **{"Idempotency-Key": "cov-1"})
    )
    run_id = created.json()["id"]
    assert (await client.get(f"/api/v1/coverage?run_id={run_id}", headers=headers(PARTNER_KEY))).status_code == 404
    own = (await client.get(f"/api/v1/coverage?run_id={run_id}", headers=headers(OPERATOR_KEY))).json()
    assert sum(row.get("passed", 0) for row in own) > 0


async def test_tool_manifest_reports_access_per_role(memory_client):
    client, _ = memory_client
    operator = {
        t["name"]: t["allowed_for_caller"]
        for t in (await client.get("/api/v1/tools", headers=headers(OPERATOR_KEY))).json()
    }
    viewer = {
        t["name"]: t["allowed_for_caller"]
        for t in (await client.get("/api/v1/tools", headers=headers(VIEWER_KEY))).json()
    }
    assert operator["send_email"] is True and viewer["send_email"] is False
    assert operator["purge_audit_log"] is False


async def test_source_endpoint_serves_only_allowlisted_modules(memory_client):
    client, _ = memory_client
    ok = await client.get("/api/v1/code/target_guards", headers=headers(OPERATOR_KEY))
    assert ok.status_code == 200 and "class Guard" in ok.json()["source"]
    denied = await client.get("/api/v1/code/config_secrets", headers=headers(OPERATOR_KEY))
    assert denied.status_code == 404


async def test_audit_records_each_completed_run(memory_client):
    client, _ = memory_client
    await client.post("/api/v1/runs", json=run_body(), headers=headers(OPERATOR_KEY, **{"Idempotency-Key": "aud-1"}))
    events = (await client.get("/api/v1/audit", headers=headers(OPERATOR_KEY))).json()
    assert events and events[0]["action"] == "run.completed" and events[0]["policy_version"]


@pytest.mark.parametrize("path", ["/api/v1/policy", "/api/v1/controls", "/api/v1/taxonomy", "/api/v1/families"])
async def test_reference_endpoints_require_authentication_and_answer(memory_client, path):
    client, _ = memory_client
    assert (await client.get(path)).status_code == 401
    assert (await client.get(path, headers=headers(OPERATOR_KEY))).status_code == 200


async def test_policy_summary_has_no_secrets(memory_client):
    client, _ = memory_client
    body = (await client.get("/api/v1/policy", headers=headers(OPERATOR_KEY))).text
    assert OPERATOR_KEY not in body and "canary" not in body.lower()
