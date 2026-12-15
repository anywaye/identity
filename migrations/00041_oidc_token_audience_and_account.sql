-- +goose Up

-- A client's OIDC access tokens may be minted for a RESOURCE rather than for
-- the client itself. The shape is the one session tokens already use: a
-- lowercase first character, then lowercase letters, digits and hyphens. The
-- check lives in the database as well as in the registration validator so a
-- row written by a future code path cannot publish an audience no verifier can
-- parse. NULL keeps every existing registration's behaviour (aud = client_id).
ALTER TABLE oidc_clients
    ADD COLUMN audience text,
    ADD CONSTRAINT oidc_clients_audience_shape
        CHECK (audience IS NULL OR audience ~ '^[a-z][a-z0-9-]{0,63}$');

-- The request records the audience resolved from the registration at authorize
-- time, so a later change to the registration cannot silently re-aim a code
-- already in flight. account_id is the tenant the CLIENT asked to act in: it
-- is never inferred from the subject's memberships. RESTRICT means an account
-- with outstanding flows cannot be deleted underneath them.
ALTER TABLE oidc_auth_requests
    ADD COLUMN audience text,
    ADD COLUMN account_id uuid REFERENCES accounts (id) ON DELETE RESTRICT,
    ADD CONSTRAINT oidc_auth_requests_audience_shape
        CHECK (audience IS NULL OR audience ~ '^[a-z][a-z0-9-]{0,63}$');

-- A refresh must carry the binding forward. The audience can be read from the
-- live registration again, but the account cannot: it was chosen by the
-- client, not by the registration, and no other row records it.
ALTER TABLE oidc_refresh_tokens
    ADD COLUMN account_id uuid REFERENCES accounts (id) ON DELETE RESTRICT;

-- +goose Down

ALTER TABLE oidc_refresh_tokens DROP COLUMN account_id;

ALTER TABLE oidc_auth_requests
    DROP CONSTRAINT oidc_auth_requests_audience_shape,
    DROP COLUMN account_id,
    DROP COLUMN audience;

ALTER TABLE oidc_clients
    DROP CONSTRAINT oidc_clients_audience_shape,
    DROP COLUMN audience;
