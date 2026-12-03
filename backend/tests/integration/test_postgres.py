"""Runs only when TEST_DATABASE_URL names a database whose name starts with p39_test (see the conftest fixture)."""

import uuid

import pytest

from app.db import Store
from app.redteam.runner import run_suite

pytestmark = pytest.mark.db


async def test_postgres_store_round_trips_runs_with_tenant_and_idempotency(test_database_url):
    store = Store(test_database_url)
    await store.initialize()
    try:
        record = run_suite(
            run_id=str(uuid.uuid4()),
            tenant_id="learning-lab",
            caller_id="c",
            purpose="postgres run check",
            mitigations=True,
            simulate="none",
            families=["tool_poisoning"],
            max_retries=1,
            deadline_seconds=60,
            policy_version="p",
            suite_version="s",
        )
        payload = record.model_dump(mode="json")
        await store.save_run(record.id, "learning-lab", f"key-{record.id}", "f" * 64, payload)
        assert (await store.get_run("learning-lab", record.id))["id"] == record.id
        assert await store.get_run("partner-tenant", record.id) is None
        assert (await store.find_by_key("learning-lab", f"key-{record.id}"))[0] == "f" * 64
        assert any(row["id"] == record.id for row in await store.list_runs("learning-lab"))
        await store.add_audit(
            {
                "id": str(uuid.uuid4()),
                "tenant_id": "learning-lab",
                "caller_id": "c",
                "action": "run.completed",
                "resource": record.id,
                "policy_version": "p",
                "outcome": "completed",
                "created_at": "2026-12-03T00:00:00+00:00",
            }
        )
        assert (await store.list_audit("learning-lab"))[0]["action"] == "run.completed"
    finally:
        await store.close()
