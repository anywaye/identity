-- +goose Up

-- 00041 added requested_account_id to two protocol tables as RESTRICT, so an
-- account with an outstanding flow could not be deleted underneath it. That was
-- the right shape for a binding nobody could clean up, but it made account (and
-- therefore user) deletion fail with a 500 the moment a flow was abandoned:
-- a token exchange that is refused at the membership gate consumes the code but
-- leaves its oidc_auth_requests row, and that row still names the account. The
-- live 0.1.22 report was exactly that -- DELETE /v1/me answered 23503 naming
-- oidc_auth_requests_requested_account_id_fkey.
--
-- The binding is protocol state belonging to the account that was requested.
-- When the account goes, there is no authorization decision left to make and no
-- token to revalidate, so the rows must go with it. CASCADE is the same answer
-- the other four FKs on these tables already give: client_row_id and subject
-- cascade, replaced_by sets null. Only requested_account_id held a deletion
-- hostage, and it is the one column the protocol never reads after deletion.
--
-- Both constraints are named explicitly. PostgreSQL gave them these names when
-- 00041 added them as inline REFERENCES; relying on the generated name here
-- would make a future rename of the column silently turn this migration into a
-- no-op that reports success.
ALTER TABLE oidc_auth_requests
    DROP CONSTRAINT oidc_auth_requests_requested_account_id_fkey;

ALTER TABLE oidc_auth_requests
    ADD CONSTRAINT oidc_auth_requests_requested_account_id_fkey
    FOREIGN KEY (requested_account_id) REFERENCES accounts (id) ON DELETE CASCADE;

ALTER TABLE oidc_refresh_tokens
    DROP CONSTRAINT oidc_refresh_tokens_requested_account_id_fkey;

ALTER TABLE oidc_refresh_tokens
    ADD CONSTRAINT oidc_refresh_tokens_requested_account_id_fkey
    FOREIGN KEY (requested_account_id) REFERENCES accounts (id) ON DELETE CASCADE;

-- +goose Down

-- Restore the 00041 behaviour: an account with outstanding flows is protected
-- from deletion rather than silently dropping them. The constraint names are
-- the ones 00041 created, so a Down leaves the schema in the shape 00041's Up
-- produced.
ALTER TABLE oidc_refresh_tokens
    DROP CONSTRAINT oidc_refresh_tokens_requested_account_id_fkey;

ALTER TABLE oidc_refresh_tokens
    ADD CONSTRAINT oidc_refresh_tokens_requested_account_id_fkey
    FOREIGN KEY (requested_account_id) REFERENCES accounts (id) ON DELETE RESTRICT;

ALTER TABLE oidc_auth_requests
    DROP CONSTRAINT oidc_auth_requests_requested_account_id_fkey;

ALTER TABLE oidc_auth_requests
    ADD CONSTRAINT oidc_auth_requests_requested_account_id_fkey
    FOREIGN KEY (requested_account_id) REFERENCES accounts (id) ON DELETE RESTRICT;
