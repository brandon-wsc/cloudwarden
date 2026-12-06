-- Revocable Lite UI sessions via per-tenant monotonic session_version (ADR 0005).

ALTER TABLE tenants ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1;
