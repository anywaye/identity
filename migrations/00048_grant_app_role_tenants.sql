-- +goose Up
-- 00046 created tenants after 00044 granted the protocol tables to the
-- runtime login; the resolver reads tenants on every request, so a deployment
-- running identity as identity_app needs SELECT on it.
-- +goose StatementBegin
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'identity_app') then
    grant select on table tenants to identity_app;
  end if;
end
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'identity_app') then
    revoke select on table tenants from identity_app;
  end if;
end
$$;
-- +goose StatementEnd
