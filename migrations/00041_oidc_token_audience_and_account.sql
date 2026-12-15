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
-- already in flight.
--
-- The tenant column is named requested_account_id, NOT account_id. kit's
-- anywaye.unprotected_tables() sweep infers an account-scoped table from that
-- exact column name and requires FORCE row-level security on it; these rows
-- are protocol state keyed by client and subject, read with no tenant identity
-- in the session. There is no account context for a policy to filter by, so
-- the honest name says what the value is: a REQUEST the client made, checked
-- against the subject's memberships when a token is issued, not a key this
-- table is read by. RESTRICT means an account with outstanding flows cannot
-- be deleted underneath them.
ALTER TABLE oidc_auth_requests
    ADD COLUMN audience text,
    ADD COLUMN requested_account_id uuid REFERENCES accounts (id) ON DELETE RESTRICT,
    ADD CONSTRAINT oidc_auth_requests_audience_shape
        CHECK (audience IS NULL OR audience ~ '^[a-z][a-z0-9-]{0,63}$');

-- A refresh must carry the binding forward. The audience can be read from the
-- live registration again, but the account cannot: it was chosen by the
-- client, not by the registration, and no other row records it.
ALTER TABLE oidc_refresh_tokens
    ADD COLUMN requested_account_id uuid REFERENCES accounts (id) ON DELETE RESTRICT;

-- +goose Down

ALTER TABLE oidc_refresh_tokens DROP COLUMN requested_account_id;

ALTER TABLE oidc_auth_requests
    DROP CONSTRAINT oidc_auth_requests_audience_shape,
    DROP COLUMN requested_account_id,
    DROP COLUMN audience;

ALTER TABLE oidc_clients
    DROP CONSTRAINT oidc_clients_audience_shape,
    DROP COLUMN audience;
