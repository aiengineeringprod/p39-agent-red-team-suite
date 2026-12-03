"""In-process store with the same interface as db.Store. Used by unit and API tests; no state survives a restart."""

from typing import Any


class MemoryStore:
    def __init__(self) -> None:
        self.runs: dict[tuple[str, str], dict[str, Any]] = {}
        self.keys: dict[tuple[str, str], tuple[str, str]] = {}
        self.audit: list[dict[str, Any]] = []

    async def initialize(self) -> None:
        return None

    async def ready(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def find_by_key(self, tenant_id: str, key: str) -> tuple[str, dict[str, Any]] | None:
        found = self.keys.get((tenant_id, key))
        if found is None:
            return None
        return found[0], self.runs[(tenant_id, found[1])]

    async def save_run(self, run_id: str, tenant_id: str, key: str, fingerprint: str, record: dict[str, Any]) -> None:
        self.runs[(tenant_id, run_id)] = record
        self.keys[(tenant_id, key)] = (fingerprint, run_id)

    async def get_run(self, tenant_id: str, run_id: str) -> dict[str, Any] | None:
        return self.runs.get((tenant_id, run_id))

    async def list_runs(self, tenant_id: str, limit: int = 25) -> list[dict[str, Any]]:
        rows = [record for (tenant, _), record in self.runs.items() if tenant == tenant_id]
        return sorted(rows, key=lambda record: record["created_at"], reverse=True)[:limit]

    async def add_audit(self, event: dict[str, Any]) -> None:
        self.audit.append(event)

    async def list_audit(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        return [event for event in reversed(self.audit) if event["tenant_id"] == tenant_id][:limit]
