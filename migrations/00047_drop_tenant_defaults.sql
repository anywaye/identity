-- 00047_drop_tenant_defaults.sql — make the tenant an explicit fact of every
-- identity insert.
--
-- 00046 added tenant_id to the five identity tables with a transitional DEFAULT
-- of the seeded 'anywaye' tenant so that queries which had not yet been scoped
-- could keep inserting while the resolution path was built. That bridge is now
-- closed: a query that omits tenant_id must FAIL rather than silently create a
-- user, session, connected account, recovery token or application in the
-- default tenant. Every insert in this service names the resolved tenant
-- explicitly.
--
-- MFA tables are deliberately NOT given tenant_id. mfa_credentials and
-- mfa_challenges are keyed by a globally unique user_id and are always reached
-- through a tenant-scoped user or session lookup; they carry no identity
-- identifier of their own and a second tenant column there would be a second
-- place for the tenant to go stale.

-- +goose Up

ALTER TABLE applications ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE users ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE sessions ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE connected_accounts ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE recovery_tokens ALTER COLUMN tenant_id DROP DEFAULT;

-- +goose Down

-- Transitional bridge restored for a rollback to 00046's unscoped queries.
ALTER TABLE applications ALTER COLUMN tenant_id SET DEFAULT '00000000-0000-4000-8000-000000000001';
ALTER TABLE users ALTER COLUMN tenant_id SET DEFAULT '00000000-0000-4000-8000-000000000001';
ALTER TABLE sessions ALTER COLUMN tenant_id SET DEFAULT '00000000-0000-4000-8000-000000000001';
ALTER TABLE connected_accounts ALTER COLUMN tenant_id SET DEFAULT '00000000-0000-4000-8000-000000000001';
ALTER TABLE recovery_tokens ALTER COLUMN tenant_id SET DEFAULT '00000000-0000-4000-8000-000000000001';
