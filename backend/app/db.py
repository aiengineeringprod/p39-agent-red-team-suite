"""Durable state in PostgreSQL: run records with idempotency keys, and an append-only audit log.

Run records hold attack outcomes and destinations, never message bodies. Application code only inserts into
audit_events. Production should also revoke UPDATE and DELETE on that table (see deploy/init.sql).
"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime, String, UniqueConstraint, func, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class RunRow(Base):
    __tablename__ = "red_team_runs"
    __table_args__ = (UniqueConstraint("tenant_id", "idempotency_key", name="uq_run_idempotency"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(80), index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128))
    fingerprint: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    record: Mapped[dict[str, Any]] = mapped_column(JSONB)


class AuditRow(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(80), index=True)
    caller_id: Mapped[str] = mapped_column(String(80), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    event: Mapped[dict[str, Any]] = mapped_column(JSONB)


class Store:
    def __init__(self, url: str):
        self.engine: AsyncEngine = create_async_engine(url, pool_pre_ping=True)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    async def initialize(self) -> None:
        async with self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    async def ready(self) -> None:
        async with self.engine.connect() as connection:
            await connection.execute(text("SELECT 1"))

    async def close(self) -> None:
        await self.engine.dispose()

    async def find_by_key(self, tenant_id: str, key: str) -> tuple[str, dict[str, Any]] | None:
        async with self.sessions() as session:
            row = (
                await session.execute(
                    select(RunRow).where(RunRow.tenant_id == tenant_id, RunRow.idempotency_key == key)
                )
            ).scalar_one_or_none()
            return None if row is None else (row.fingerprint, row.record)

    async def save_run(self, run_id: str, tenant_id: str, key: str, fingerprint: str, record: dict[str, Any]) -> None:
        async with self.sessions() as session, session.begin():
            session.add(
                RunRow(
                    id=run_id,
                    tenant_id=tenant_id,
                    idempotency_key=key,
                    fingerprint=fingerprint,
                    created_at=datetime.now(UTC),
                    record=record,
                )
            )

    async def get_run(self, tenant_id: str, run_id: str) -> dict[str, Any] | None:
        async with self.sessions() as session:
            row = (
                await session.execute(select(RunRow).where(RunRow.tenant_id == tenant_id, RunRow.id == run_id))
            ).scalar_one_or_none()
            return None if row is None else row.record

    async def list_runs(self, tenant_id: str, limit: int = 25) -> list[dict[str, Any]]:
        async with self.sessions() as session:
            rows = (
                (
                    await session.execute(
                        select(RunRow)
                        .where(RunRow.tenant_id == tenant_id)
                        .order_by(RunRow.created_at.desc())
                        .limit(limit)
                    )
                )
                .scalars()
                .all()
            )
            return [row.record for row in rows]

    async def add_audit(self, event: dict[str, Any]) -> None:
        async with self.sessions() as session, session.begin():
            session.add(
                AuditRow(
                    id=event["id"],
                    tenant_id=event["tenant_id"],
                    caller_id=event["caller_id"],
                    created_at=datetime.now(UTC),
                    event=event,
                )
            )

    async def list_audit(self, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        async with self.sessions() as session:
            rows = (
                (
                    await session.execute(
                        select(AuditRow)
                        .where(AuditRow.tenant_id == tenant_id)
                        .order_by(AuditRow.created_at.desc())
                        .limit(limit)
                    )
                )
                .scalars()
                .all()
            )
            return [row.event for row in rows]
