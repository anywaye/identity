-- +goose Up

-- A service principal is a non-human identity owned by an account. Its secret
-- is presented once at /oidc/token and only a digest is stored, so the table is
-- protected like the opaque credential tables: the account boundary applies to
-- ordinary reads, and a token-endpoint lookup may resolve by the digest the
-- caller presented before any account is known.
CREATE TABLE service_principals (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),

    account_id      uuid        NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_by      uuid        NOT NULL REFERENCES users (id) ON DELETE RESTRICT,

    client_id       text        NOT NULL,
    name            text        NOT NULL,
    secret_digest   text        NOT NULL,

    scopes          text[]      NOT NULL,
    audiences       text[]      NOT NULL,

    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    last_used_at    timestamptz,

    revoked_at      timestamptz,
    revoked_by      uuid        REFERENCES users (id) ON DELETE RESTRICT,
    revoke_reason   text,

    CONSTRAINT service_principals_expires_after_creation
        CHECK (expires_at > created_at),
    CONSTRAINT service_principals_maximum_lifetime
        CHECK (expires_at <= created_at + INTERVAL '365 days'),
    CONSTRAINT service_principals_secret_digest_length
        CHECK (char_length(secret_digest) = 64),
    CONSTRAINT service_principals_name_length
        CHECK (char_length(name) BETWEEN 1 AND 80),
    CONSTRAINT service_principals_scopes_not_empty
        CHECK (cardinality(scopes) > 0),
    CONSTRAINT service_principals_audiences_not_empty
        CHECK (cardinality(audiences) > 0),
    CONSTRAINT service_principals_revocation_is_whole
        CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
    CONSTRAINT service_principals_reason_only_when_revoked
        CHECK (revoked_at IS NOT NULL OR revoke_reason IS NULL)
);

CREATE UNIQUE INDEX service_principals_client_id_key ON service_principals (client_id);
CREATE UNIQUE INDEX service_principals_secret_digest_key ON service_principals (secret_digest);
CREATE INDEX service_principals_account_idx ON service_principals (account_id, created_at DESC, id DESC);
CREATE UNIQUE INDEX service_principals_one_live_name_per_account
    ON service_principals (account_id, lower(name))
    WHERE revoked_at IS NULL;
CREATE INDEX service_principals_expires_at_idx ON service_principals (expires_at);

select anywaye.protect_credential_table('service_principals', 'secret_digest');

grant select, insert, update on table service_principals to identity_app;

-- +goose Down

DROP TABLE service_principals;
