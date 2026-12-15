-- 00042_oidc_clients_protocol_read.sql — let an account-less OIDC request read a client.
--
-- WHAT WENT WRONG LIVE. 00016 protects oidc_clients with FORCE ROW LEVEL SECURITY
-- and four policies whose entire qualifier is
-- `account_id = (select anywaye.current_account_id())`. That is right for the
-- account routes and for every write, but an OIDC protocol request has no
-- account by design. It arrives with a client_id, or an Origin, or a code, and
-- the account is what the flow is trying to discover or bind — there is nothing
-- to set `anywaye.account_id` from before the client row has been read. With a
-- NULL identity the comparison is NULL for every row, so
-- `Storage.GetClientByClientID`, `Store.ActiveOrigins`, the authorize create and
-- every auth-code or refresh join that starts from a client all read zero rows.
-- The observed sequence was a successful registration (account context set),
-- immediately followed by discovery with the registered Origin carrying no
-- ACAO and `/oidc/authorize` answering 400 "unable to retrieve client by id".
--
-- WHY NOT ONE OF THE USUAL ESCAPES. The serving role stays NOSUPERUSER and
-- NOBYPASSRLS, so no request can opt out of RLS. FORCE stays on, because the
-- migration role owns these tables and an owner exemption would leave every
-- policy in 00016 decorative. A SECURITY DEFINER reader does not help either —
-- FORCE applies to the definer too. Tests missed this because their fixtures
-- clone tables with `LIKE ... INCLUDING ALL`, which copies columns, defaults
-- and indexes but NOT row-level-security policies.
--
-- WHAT THIS ADDS. One PERMISSIVE SELECT policy, for the same two roles 00016
-- names — resolved AT RUNTIME as `current_user` and `current_user || '_app'`,
-- not written down. kit's prod cluster runs migrations as identity_app, whose
-- companion login role is identity_app_app; a provisioned local/test cluster
-- runs as identity with identity_app. A hardcoded `TO identity, identity_app`
-- fails on prod with `role "identity" does not exist` (42704) before the policy
-- is created and leaves no version-42 row in goose_db_version, which is why
-- editing this applied-but-unrecorded file is safe. Mirroring protect_table, a
-- missing role is a clear exception rather than a policy naming a role that
-- can never match. When there is no account context it lets a protocol request resolve
-- the registration rows it needs — the client's redirect URIs, auth method,
-- secret digest and allowed origins. When an account context IS set, the
-- second disjunct collapses to the very predicate 00016 already uses, so this
-- policy grants that account only its own rows and widens nothing for an
-- authenticated caller. It is SELECT only: the original insert, update and
-- delete policies, with their account-scoped WITH CHECK clauses, are untouched.
--
-- WHY NOT USING(true). An unqualified `true` would make every account-context
-- session see every tenant's registrations and would let a no-account session
-- read whatever a future migration adds to the table. The two disjuncts name
-- exactly the one case that was broken and leave the other one scoped.

-- +goose Up

-- +goose StatementBegin
DO $protocol_read$
declare
  owner_role text := current_user;
  login_role text := current_user || '_app';
begin
  if not exists (select 1 from pg_roles where rolname = owner_role) then
    raise exception '00042: migration role % does not exist.', owner_role
      using errcode = 'undefined_object';
  end if;

  if not exists (select 1 from pg_roles where rolname = login_role and rolcanlogin) then
    raise exception '00042: % is not a LOGIN role on this cluster.', login_role
      using errcode = 'undefined_object',
            hint = 'kit provisions <service> and <service>_app; this migration names current_user and current_user || ''_app'' at runtime so it works under either naming (prod identity_app/identity_app_app, local identity/identity_app).';
  end if;

  execute format(
    'create policy %I on %s for select to %I, %I using (%s)',
    'oidc_clients_anywaye_protocol_select',
    'oidc_clients',
    owner_role,
    login_role,
    'anywaye.current_account_id() is null or account_id = anywaye.current_account_id()'
  );
end
$protocol_read$;
-- +goose StatementEnd

-- +goose Down

DROP POLICY IF EXISTS oidc_clients_anywaye_protocol_select ON oidc_clients;
