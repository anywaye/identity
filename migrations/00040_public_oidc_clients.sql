-- +goose Up

-- A public client (authorization code + PKCE) has no secret to store. Making
-- the digest nullable in the database rather than only in a handler means a
-- row cannot claim to be public while still carrying a credential nobody was
-- told about: the last CHECK ties the auth method to the digest's presence.
ALTER TABLE oidc_clients DROP CONSTRAINT oidc_clients_secret_digest_length;

ALTER TABLE oidc_clients ALTER COLUMN secret_digest DROP NOT NULL;

ALTER TABLE oidc_clients
    ADD COLUMN token_endpoint_auth_method text NOT NULL DEFAULT 'client_secret_basic',
    ADD COLUMN allowed_origins text[] NOT NULL DEFAULT '{}';

ALTER TABLE oidc_clients
    ADD CONSTRAINT oidc_clients_auth_method_supported
        CHECK (token_endpoint_auth_method IN ('client_secret_basic', 'none')),
    ADD CONSTRAINT oidc_clients_secret_digest_length
        CHECK (secret_digest IS NULL OR char_length(secret_digest) = 64),
    ADD CONSTRAINT oidc_clients_secret_matches_auth_method
        CHECK ((token_endpoint_auth_method = 'none') = (secret_digest IS NULL));

-- +goose Down

ALTER TABLE oidc_clients DROP CONSTRAINT oidc_clients_secret_matches_auth_method;
ALTER TABLE oidc_clients DROP CONSTRAINT oidc_clients_auth_method_supported;
ALTER TABLE oidc_clients DROP CONSTRAINT oidc_clients_secret_digest_length;

-- Re-adding NOT NULL fails while a public client exists, which is the honest
-- rollback: those registrations have to be re-registered as confidential first.
-- Minting a digest here would invent a credential for a client that never had
-- one, so the migration refuses rather than fabricating one.
ALTER TABLE oidc_clients
    ADD CONSTRAINT oidc_clients_secret_digest_length
        CHECK (char_length(secret_digest) = 64);
ALTER TABLE oidc_clients ALTER COLUMN secret_digest SET NOT NULL;
ALTER TABLE oidc_clients DROP COLUMN allowed_origins;
ALTER TABLE oidc_clients DROP COLUMN token_endpoint_auth_method;
