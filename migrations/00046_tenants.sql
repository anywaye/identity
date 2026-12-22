-- 00046_tenants.sql — the tenant isolation boundary, laid down before the
-- queries that use it.
--
-- WHAT CHANGES AND WHY IT IS DELIBERATE. Until this migration identity treated
-- its identity tables as global to the whole deployment:
--
--   00002_users.sql declared `CREATE UNIQUE INDEX users_email_key ON users (email)`,
--     so one email address could exist once across every product on the instance.
--   00008_connected_accounts.sql declared
--     `CREATE UNIQUE INDEX connected_accounts_provider_uid_key ON connected_accounts
--      (provider, provider_uid)`, so one Google or GitHub identity could link to
--     one user across every product.
--   00016_account_isolation.sql:55-66 wrote that down as an architectural fact:
--     users, sessions, recovery_tokens and mfa_* were "GLOBAL BY CONSTRUCTION"
--     because there was no scope to filter by before a request was authenticated,
--     and connected_accounts was "per-USER, not per-account" because a person
--     could hold links under several accounts.
--
-- Auth0-style tenancy changes that premise, not as a preference for one product
-- over another but as a fact about what identity is: every project — own or
-- external — is an EQUAL TENANT. There is no privileged internal flag, no
-- special case for anywaye's own applications, and no global user directory that
-- one product can use to recognise a person in another. Uniqueness becomes
-- per-tenant on email and on (provider, provider_uid), so the same human can
-- have an account with the same address in two tenants and link the same Google
-- identity in each without either tenant learning of the other.
--
-- THE SHAPE. `tenants` is the boundary: applications and accounts belong to one
-- tenant, and users, connected_accounts, sessions and recovery_tokens carry a
-- NOT NULL tenant_id referencing it. applications also gains
-- allowed_redirect_bases: the bare origins an application may redirect to, held
-- on the application itself rather than in a deployment-wide environment map.
--
-- BACKFILL AND TRANSITION. All existing rows are backfilled to the seeded
-- 'anywaye' tenant ('00000000-0000-4000-8000-000000000001') inside one
-- StatementBegin/End transaction before tenant_id becomes NOT NULL, so no row
-- is left without a tenant. The column keeps that tenant id as its DEFAULT for
-- now: this migration does NOT change sign-in, social callback, session lookup
-- or any other query, so existing inserts must keep landing in the default
-- tenant until the next packet threads the resolved tenant through them. That
-- default is a transition bridge, not a new tenancy policy — the next packet
-- scopes the queries and drops the default.

-- +goose Up

CREATE TABLE tenants (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),

    key             text        NOT NULL,

    name            text        NOT NULL,

    created_at      timestamptz NOT NULL DEFAULT now(),

    created_by      uuid        REFERENCES users (id) ON DELETE RESTRICT,

    CONSTRAINT tenants_key_shape
        CHECK (key ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND char_length(key) BETWEEN 1 AND 63),

    CONSTRAINT tenants_name_length
        CHECK (char_length(name) BETWEEN 1 AND 120)
);

CREATE UNIQUE INDEX tenants_key_key ON tenants (key);

-- The default tenant has a fixed id so the transition DEFAULT on the five
-- tenant_id columns can name it without a subquery. created_by is NULL here:
-- the circular reference to users is resolved by the backfill below, not by
-- inventing a user row.
INSERT INTO tenants (id, key, name) VALUES
    ('00000000-0000-4000-8000-000000000001', 'anywaye', 'Anywaye');

-- +goose StatementBegin
ALTER TABLE applications
    ADD COLUMN tenant_id uuid DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants (id);
ALTER TABLE users
    ADD COLUMN tenant_id uuid DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants (id);
ALTER TABLE sessions
    ADD COLUMN tenant_id uuid DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants (id);
ALTER TABLE connected_accounts
    ADD COLUMN tenant_id uuid DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants (id);
ALTER TABLE recovery_tokens
    ADD COLUMN tenant_id uuid DEFAULT '00000000-0000-4000-8000-000000000001' REFERENCES tenants (id);

UPDATE applications
    SET tenant_id = '00000000-0000-4000-8000-000000000001';
UPDATE users
    SET tenant_id = '00000000-0000-4000-8000-000000000001';
UPDATE sessions
    SET tenant_id = '00000000-0000-4000-8000-000000000001';
UPDATE connected_accounts
    SET tenant_id = '00000000-0000-4000-8000-000000000001';
UPDATE recovery_tokens
    SET tenant_id = '00000000-0000-4000-8000-000000000001';

ALTER TABLE applications ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE users ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE sessions ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE connected_accounts ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE recovery_tokens ALTER COLUMN tenant_id SET NOT NULL;
-- +goose StatementEnd

DROP INDEX IF EXISTS users_email_key;
CREATE UNIQUE INDEX users_tenant_email_key ON users (tenant_id, email);

DROP INDEX IF EXISTS connected_accounts_provider_uid_key;
CREATE UNIQUE INDEX connected_accounts_tenant_provider_uid_key ON connected_accounts (tenant_id, provider, provider_uid);

CREATE INDEX applications_tenant_id_idx ON applications (tenant_id);
CREATE INDEX users_tenant_id_idx ON users (tenant_id);
CREATE INDEX sessions_tenant_id_idx ON sessions (tenant_id);
CREATE INDEX connected_accounts_tenant_id_idx ON connected_accounts (tenant_id);
CREATE INDEX recovery_tokens_tenant_id_idx ON recovery_tokens (tenant_id);

ALTER TABLE applications
    ADD COLUMN allowed_redirect_bases text[] NOT NULL DEFAULT '{}';

-- The three originally seeded applications were backfilled to the default
-- tenant above; only anywaye's redirect base needs setting here.
UPDATE applications SET allowed_redirect_bases = ARRAY['https://anywaye.com', 'https://www.anywaye.com'] WHERE key = 'anywaye';

-- Kawibot is an equal tenant's application, seeded alongside anywaye/boat/boax
-- with its own bare redirect origins.
INSERT INTO applications (tenant_id, key, name, kind, domain, allowed_redirect_bases) VALUES
    ('00000000-0000-4000-8000-000000000001', 'kawibot', 'Kawibot', 'web', 'kawibot.com', ARRAY['https://kawibot.com', 'https://www.kawibot.com']);

-- +goose Down

DELETE FROM applications WHERE key = 'kawibot';

ALTER TABLE applications DROP COLUMN allowed_redirect_bases;

DROP INDEX applications_tenant_id_idx;
DROP INDEX users_tenant_id_idx;
DROP INDEX sessions_tenant_id_idx;
DROP INDEX connected_accounts_tenant_id_idx;
DROP INDEX recovery_tokens_tenant_id_idx;

DROP INDEX users_tenant_email_key;
CREATE UNIQUE INDEX users_email_key ON users (email);

DROP INDEX connected_accounts_tenant_provider_uid_key;
CREATE UNIQUE INDEX connected_accounts_provider_uid_key ON connected_accounts (provider, provider_uid);

ALTER TABLE applications DROP COLUMN tenant_id;
ALTER TABLE users DROP COLUMN tenant_id;
ALTER TABLE sessions DROP COLUMN tenant_id;
ALTER TABLE connected_accounts DROP COLUMN tenant_id;
ALTER TABLE recovery_tokens DROP COLUMN tenant_id;

DROP INDEX tenants_key_key;
DROP TABLE tenants;
