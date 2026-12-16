-- +goose Up

-- 00035 created oidc_refresh_tokens and 00036 created applications, but
-- neither granted the service's app login any privilege on the new tables.
-- That is a production defect, not a test-infrastructure one: identity runs
-- with the app DSN, so the provider could not mint, rotate or revoke a refresh
-- token, and the applications store could not create, rename or delete an
-- application. The old test fixture masked it by granting DML on LIKE-cloned
-- private tables, which is why every test was green.
--
-- Only the four DML privileges the stores actually issue are granted, and
-- only on these two app-facing tables. goose_db_version stays owner-only, and
-- the audit tables keep their deliberately narrow grants. There is no RLS on
-- either table, so no policy is created or weakened here.
GRANT SELECT, INSERT, UPDATE, DELETE ON oidc_refresh_tokens TO identity_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON applications TO identity_app;

-- +goose Down

REVOKE SELECT, INSERT, UPDATE, DELETE ON oidc_refresh_tokens FROM identity_app;
REVOKE SELECT, INSERT, UPDATE, DELETE ON applications FROM identity_app;
