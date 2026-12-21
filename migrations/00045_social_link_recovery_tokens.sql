
-- +goose Up

-- +goose StatementBegin
ALTER TABLE recovery_tokens
    DROP CONSTRAINT recovery_tokens_purpose_is_known,
    ADD  CONSTRAINT recovery_tokens_purpose_is_known
        CHECK (purpose IN ('password_reset', 'email_change', 'verify_email', 'session_link', 'social_link'));
-- +goose StatementEnd

ALTER TABLE recovery_tokens
    ADD COLUMN social_email           text,
    ADD COLUMN provider               text,
    ADD COLUMN provider_uid           text,
    ADD COLUMN access_token_ciphertext text,
    ADD COLUMN refresh_token_ciphertext text,
    ADD COLUMN provider_expires_at    timestamptz;

-- +goose StatementBegin
ALTER TABLE recovery_tokens
    ADD CONSTRAINT recovery_tokens_social_link_is_bound
        CHECK ((purpose = 'social_link') =
               (social_email IS NOT NULL AND provider IS NOT NULL AND
                provider_uid IS NOT NULL AND access_token_ciphertext IS NOT NULL)),
    ADD CONSTRAINT recovery_tokens_social_email_is_normalized
        CHECK (social_email IS NULL OR social_email = lower(social_email)),
    ADD CONSTRAINT recovery_tokens_social_ciphertext_length
        CHECK (access_token_ciphertext IS NULL OR
               char_length(access_token_ciphertext) BETWEEN 4 AND 4096);
-- +goose StatementEnd

-- +goose Down

ALTER TABLE recovery_tokens
    DROP CONSTRAINT recovery_tokens_social_ciphertext_length,
    DROP CONSTRAINT recovery_tokens_social_email_is_normalized,
    DROP CONSTRAINT recovery_tokens_social_link_is_bound;

ALTER TABLE recovery_tokens
    DROP COLUMN provider_expires_at,
    DROP COLUMN refresh_token_ciphertext,
    DROP COLUMN access_token_ciphertext,
    DROP COLUMN provider_uid,
    DROP COLUMN provider,
    DROP COLUMN social_email;

-- +goose StatementBegin
ALTER TABLE recovery_tokens
    DROP CONSTRAINT recovery_tokens_purpose_is_known,
    ADD  CONSTRAINT recovery_tokens_purpose_is_known
        CHECK (purpose IN ('password_reset', 'email_change', 'verify_email', 'session_link'));
-- +goose StatementEnd
