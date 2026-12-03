-- Run once by the Postgres image on first start. Tables are also created by the API (SQLAlchemy create_all).
-- Production: keep audit_events append-only for the application role.
CREATE TABLE IF NOT EXISTS red_team_runs (
  id VARCHAR(36) PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  idempotency_key VARCHAR(128) NOT NULL,
  fingerprint VARCHAR(64) NOT NULL,
  created_at TIMESTAMPTZ DEFAULT now(),
  record JSONB NOT NULL,
  CONSTRAINT uq_run_idempotency UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS ix_red_team_runs_tenant ON red_team_runs (tenant_id);

CREATE TABLE IF NOT EXISTS audit_events (
  id VARCHAR(36) PRIMARY KEY,
  tenant_id VARCHAR(80) NOT NULL,
  caller_id VARCHAR(80) NOT NULL,
  created_at TIMESTAMPTZ DEFAULT now(),
  event JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_events_tenant ON audit_events (tenant_id);
CREATE INDEX IF NOT EXISTS ix_audit_events_caller ON audit_events (caller_id);
-- Least privilege for the application role (example, run by a DBA):
-- REVOKE UPDATE, DELETE ON audit_events FROM p39_app;
