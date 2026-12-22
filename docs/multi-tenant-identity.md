# Multi-tenant identity: the shipped model

This document describes the Auth0-style multi-tenant model that identity actually
ships today, so the next agent or operator can use and extend it without
reconstructing it from migrations. It is a map of **implemented** behaviour with
exact file references, and an explicit list of the pieces that are not built yet.

The one-line premise, stated first because every other rule follows from it:
**every project — own or external — is an equal tenant.** There is no privileged
internal flag, no "first-party" user directory, and no way for one product to
recognise a person who exists only in another.

## 1. The hierarchy

```
tenant (the isolation boundary)
 ├── applications (client registrations: key, domain, kind, allowed_redirect_bases)
 │     └── OIDC client registrations (oidc_clients: client_id, audience, ...)
 └── users  ──► accounts (workspaces / organizations, existing RLS layer)
       ├── connected_accounts
       ├── sessions
       └── recovery_tokens
```

**Tenant.** `tenants` is created by
[`migrations/00046_tenants.sql`](../migrations/00046_tenants.sql): `id`,
`key` (unique, `^[a-z0-9]+(-[a-z0-9]+)*$`, 1–63 chars), `name`, `created_at`,
`created_by`. The seeded default is `key='anywaye'`, `name='Anywaye'` at the
fixed id `00000000-0000-4000-8000-000000000001`, so a migration or command can
name it without a subquery. `tenants.DefaultKey`,
`tenants.DefaultTenantID()` and `applications.DefaultTenantID` in
[`internal/tenants/tenants.go`](../internal/tenants/tenants.go) and
[`internal/applications/applications.go`](../internal/applications/applications.go)
name that same row; the three are kept in agreement rather than independently
hard-coded. `tenants` has no `internal`, `first_party` or `privileged` column,
and nothing in the resolver checks one.

**Applications.** [`migrations/00036_applications.sql`](../migrations/00036_applications.sql)
creates `applications` with `key` (unique), `name`, `kind` (`web`, `native`,
`m2m`, `service`), `domain` and `created_by`. `00046` adds `tenant_id` (`NOT NULL`
FK to `tenants(id)`) and `allowed_redirect_bases text[]` (bare `http(s)` origins,
no path, query, fragment or userinfo — validated by
`config.ParseRedirectOrigin` in [`internal/config/config.go`](../internal/config/config.go)
and `applications.ValidateAllowedRedirectBases`). An application's key and its
domain are both lookup handles: `tenants.Resolver.ResolveByApplicationKey` and
`ResolveByDomain` join `applications` to `tenants` in one statement so a key can
never be resolved against one tenant and acted in against another. `00046`
backfills `anywaye`, `boat`, `boax` (from `00036`) and seeds `kawibot` with
`domain='kawibot.com'` and its own bare redirect origins. **All four seeded
applications sit in the default `anywaye` tenant**, so they share its directory;
a genuinely separate tenant requires a new `tenants` row and applications
assigned to it. `PATCH /v1/applications/{key}` refuses `tenant_id`
(`422` in [`internal/httpapi/applications.go`](../internal/httpapi/applications.go)):
moving an application between tenants would move its whole identity population
across an isolation boundary in one write.

An application is **not** an OIDC client registration. `oidc_clients` is the
separate table with the per-client `audience` column from
[`migrations/00041_oidc_token_audience_and_account.sql`](../migrations/00041_oidc_token_audience_and_account.sql)
(`NULL` keeps `aud = client_id`) and protocol-specific rules in
[`internal/oidc/`](../internal/oidc). Keep the two concepts distinct when
extending either one.

**Accounts.** `accounts` ([`migrations/00005_accounts.sql`](../migrations/00005_accounts.sql))
and `account_users` are the pre-existing workspace/organization layer inside a
tenant. They have **no `tenant_id` column**: membership is reached through a
tenant-scoped user, and the account boundary is enforced by Postgres RLS via
`anywaye.begin_account` / `anywaye.begin_user` and `tenancy.TxRunner` in
[`internal/tenancy/scope.go`](../internal/tenancy/scope.go), laid down in
[`migrations/00016_account_isolation.sql`](../migrations/00016_account_isolation.sql).
The `users.signup_application_id` attribution column from `00036` records which
application a user signed up on; it does not choose the tenant.

**What "tenant isolation boundary" means today, concretely:** `users`,
`connected_accounts`, `sessions`, `recovery_tokens` and `applications` carry a
`NOT NULL tenant_id` FK. Provider credentials, branding and the OIDC issuer are
**deployment-wide, not per-tenant** — see §7.

## 2. Uniqueness and scoping: why 00046/00047 broke with the past

Before `00046`, the schema was global by construction:

- [`migrations/00002_users.sql`](../migrations/00002_users.sql) declared
  `CREATE UNIQUE INDEX users_email_key ON users (email)`.
- [`migrations/00008_connected_accounts.sql`](../migrations/00008_connected_accounts.sql)
  declared `CREATE UNIQUE INDEX connected_accounts_provider_uid_key ON connected_accounts (provider, provider_uid)`.
- [`migrations/00016_account_isolation.sql`](../migrations/00016_account_isolation.sql)
  lines 55–62 wrote that down as architecture: `users`, `sessions`,
  `recovery_tokens` and `mfa_*` were "GLOBAL BY CONSTRUCTION", and
  `connected_accounts` was per-USER rather than per-ACCOUNT.

`00046` deliberately replaces that premise, and its own header records the
break: the same human can hold an account with the same email in two tenants
and link the same Google or GitHub identity in each, without either tenant
learning of the other. It drops both global unique indexes and creates:

- `users_tenant_email_key ON users (tenant_id, email)`
- `connected_accounts_tenant_provider_uid_key ON connected_accounts (tenant_id, provider, provider_uid)`
- `applications_tenant_id_idx`, `users_tenant_id_idx`, `sessions_tenant_id_idx`,
  `connected_accounts_tenant_id_idx`, `recovery_tokens_tenant_id_idx`

All five tables were backfilled inside one `StatementBegin`/`End` transaction
before `tenant_id` became `NOT NULL`. `00046` left a transitional `DEFAULT` of the
`anywaye` tenant id on those five columns so unscoped queries could keep
inserting while resolution was being threaded through the service.

[`migrations/00047_drop_tenant_defaults.sql`](../migrations/00047_drop_tenant_defaults.sql)
closes that bridge: it drops all five `DEFAULT`s. A query that omits `tenant_id`
now **fails** rather than silently creating a row in the default tenant. The
stores enforce the same rule in Go — `sessions.ErrTenantRequired` in
[`internal/sessions/store.go`](../internal/sessions/store.go),
`recovery.ErrTenantRequired` in
[`internal/recovery/store.go`](../internal/recovery/store.go) — and every insert
names the resolved tenant explicitly. `tenants.TenantIDFromContext(ctx)` in
`internal/tenants/tenants.go` is the single read point: it returns the
resolution's tenant id when present and the explicit `DefaultTenantID()` when a
context has no resolution (a direct service call or operator command), never a
column default.

**Why `mfa_*` stays keyed by `user_id`.** `00047`'s header explains it:
`mfa_credentials` and `mfa_challenges` are reached only through a tenant-scoped
user or session lookup, carry no identity identifier of their own, and a second
tenant column there would be a second place for the tenant to go stale. Adding
one is a decision that has to be argued against that constraint, not a tidy-up.

## 3. Request resolution

[`internal/tenants/tenants.go`](../internal/tenants/tenants.go) owns
`Resolver.ResolveRequest(ctx, q, key, domain)`:

1. **Explicit `application` / `client_id` wins.** An unknown key returns
   `ErrUnknownApplication`, never a default-tenant fallback.
2. **Mismatch is refused.** If a key and a registered `domain` resolve to two
   different applications, `ErrApplicationMismatch` is returned rather than
   guessing (the same refusal applies to conflicting `application`/`client_id`
   values in one request).
3. **Domain fallback.** With no key, a registered domain selects its application
   and tenant.
4. **Legacy default.** When neither names an application,
   `DefaultResolution()` selects the seeded `anywaye` tenant explicitly, so
   pre-tenant callers keep working.

[`internal/httpapi/tenant.go`](../internal/httpapi/tenant.go) wires this as
middleware via `WithTenantResolver` (attached in
[`cmd/identity/main.go`](../cmd/identity/main.go) when `DATABASE_URL` is set).
`requestApplicationKey` reads `application` or `client_id` from the query string
or a JSON body; `requestDomain` uses the `Origin` host when present, otherwise
the request `Host` without its port. The resolution is attached to the request
context with `tenants.WithResolution`; `/healthz` and `/readyz` bypass the
middleware so tenant resolution can never turn a database outage into a probe
error. Refusals are `400`: `application/problem+json` on `/v1/*`, and RFC 6749's
`{"error":"invalid_request"}` on `/oidc/*` and `/.well-known/*`.

Every entrypoint then reads `tenants.TenantIDFromContext(ctx)`:

- signup, login, session authenticate / list / revoke and user-by-email in
  [`internal/auth/service.go`](../internal/auth/service.go);
- password reset, email verification, email change, session-link and social-link
  redemption in [`internal/recovery/`](../internal/recovery) (all store reads and
  writes carry `tenant_id`);
- social sign-in and linking in [`internal/auth/social.go`](../internal/auth/social.go)
  (`ByProviderUID`, `Create`, `RefreshTokens`, `ByEmail`, `Live`/`Consume`);
- account-scoped token minting in
  [`internal/httpapi/sessiontokens.go`](../internal/httpapi/sessiontokens.go)
  → `internal/oidc/mint.go`, where `tenant_id` from the resolved session is
  signed into the token.

A session or proof token from one tenant is looked up under that tenant's
`tenant_id` and is simply not found in another — `internal/auth/tenant_isolation_test.go`
asserts that A's session token cannot authenticate or be listed in B, and
`tenants.ErrTenantMismatch` names the sentinel for a credential belonging to a
different tenant.

## 4. Social login flow

The two routes are `GET /v1/auth/oauth/{provider}` and its `/callback`, plus
`POST /v1/social-link/confirm`, mounted by `registerSocialRoutes` in
[`internal/httpapi/oauth.go`](../internal/httpapi/oauth.go) only when providers
are configured ([`internal/httpapi/social_wiring.go`](../internal/httpapi/social_wiring.go),
[`cmd/identity/main.go`](../cmd/identity/main.go)'s `buildSocial`).

**Start** — `GET /v1/auth/oauth/{provider}?application=<key>&redirect_base=<origin>`.
`application` is the contract; `project` and `client_id` are retained as
deprecated aliases (`applicationParam` in `internal/httpapi/oauth.go`). The
application is resolved through `o.social.ResolveApplication`, backed by
`tenants.Resolver.ResolveByApplicationKey` (wired in `buildSocial`); with no key,
`o.tenantResolver.ResolveRequest` runs against the domain and falls back to the
default tenant. An unknown key is a `400` with no redirect and no state cookie.

`redirect_base`, when present, is matched **only** against the resolved
application's `allowed_redirect_bases` via `resolveRedirectBase` (exact bare
origin equality after trimming one trailing slash). A base belonging to another
application, a path-bearing base, or a `redirect_base` with no known application
is refused with `400`. The deprecated `OAUTH_PROJECTS` and
`OAUTH_ALLOWED_REDIRECT_BASES` environment variables are still parsed at startup
so existing deployments boot, with a warning in `buildSocial`, and are passed
nowhere into the social flow.

`oauth.NewStateWithApplication` in
[`internal/oauth/state.go`](../internal/oauth/state.go) seals the provider name,
application key, tenant id and chosen redirect base into one `__Host-oauth-state`
cookie value alongside random bytes; the provider's `state` is compared
byte-for-byte with that cookie.

**Callback** — `oauth.VerifyState` first, then `oauth.ApplicationStateFromState`
to read the application, tenant and base out of the cookie. `handleSocialCallback`
re-resolves the application through the registry, refuses if its tenant no longer
matches the one in the state, refuses if the state's tenant is a non-default
tenant that is no longer known, and **re-validates the carried `redirect_base`
against the freshly read `allowed_redirect_bases`**. Only then does it attach
`tenants.WithResolution` to the context and call `o.social.Callback`, so the
exchange, the `connected_accounts` lookup, user creation, email proof and session
minting all happen in the state's tenant. The cookies are cleared before the
code is spent.

**Linking.** Two tenant-scoped paths exist, both in
[`internal/auth/social.go`](../internal/auth/social.go):

- **Signed-in link flow** (`LinkTo` set by `__Host-oauth-link` + a resolving
  session): `SocialService.link` looks up `ByProviderUID` under
  `TenantIDFromContext(ctx)`, refuses `oauth.ErrAlreadyLinked` if it belongs to
  another user, and creates or refreshes the connected account with the same
  tenant id.
- **Email-proof link flow** (`proveEmail` / `ConfirmSocialLink`, backed by
  `recovery.MintSocialLink` in
  [`internal/recovery/social_link.go`](../internal/recovery/social_link.go) and
  migrations/00045): when a provider reports an address that already has a user
  in the tenant but no linked provider identity, the callback mails a one-use
  `social_link` recovery token bound to `tenant_id`, `user_id`, address, provider
  and `provider_uid` plus sealed provider tokens. `POST /v1/social-link/confirm`
  looks up that token with `TenantIDFromContext(ctx)` and spends it in the same
  tenant's transaction as the `connected_accounts` insert. Auto-linking on the
  callback alone is deliberately refused as an account takeover.

## 5. SSO versus isolation — the Auth0 way

This is a **provisioning decision, not a per-request client switch**:

- Multiple applications registered with the **same `tenant_id`** share one user
  directory, so a person who signed in once is known to all of them: that is SSO.
  The four seeded applications (`anywaye`, `boat`, `boax`, `kawibot`) are all in
  the default `anywaye` tenant and therefore share it today.
- Applications in **different tenants** have isolated directories: the same
  email or Google uid in two tenants creates two users, two sessions, two sets
  of connected accounts and two sets of recovery tokens, and credentials from
  one are not accepted in the other.

Choosing SSO means pointing the applications at one tenant; choosing isolation
means creating a separate `tenants` row. No request header, body field or query
parameter can change which tenant owns a registered application, because
`applications.tenant_id` is fixed at creation and every lookup joins through it.

## 6. Operator how-to: adding a project / tenant

There is no tenant-creation HTTP route. A new tenant is a row in `tenants`,
created by migration or direct SQL with an operator connection (the
`tenants.key` shape and uniqueness constraints apply). Example, using an
explicit key and name:

```sql
INSERT INTO tenants (key, name) VALUES ('acme', 'Acme')
RETURNING id;
```

Then register its application(s) either by SQL or through the staff HTTP
surface. With SQL, supply the tenant id returned above and bare origins:

```sql
INSERT INTO applications (tenant_id, key, name, kind, domain, allowed_redirect_bases)
VALUES ('<tenant-uuid>', 'acme-app', 'Acme App', 'web', 'app.acme.test',
        ARRAY['https://app.acme.test']);
```

Or use `POST /v1/applications` with a **staff session** (`requireStaffSession` in
[`internal/httpapi/staff.go`](../internal/httpapi/staff.go); a scoped API key is
403, and `user.is_staff` is required):

```json
{
  "key": "acme-app",
  "name": "Acme App",
  "kind": "web",
  "domain": "app.acme.test",
  "tenant_id": "<tenant-uuid>",
  "allowed_redirect_bases": ["https://app.acme.test"]
}
```

`tenant_id` is optional on create and defaults to the seeded `anywaye` tenant
(`applications.ValidateCreateInput`); an explicit unknown id is `422
validation_failed` (`ErrUnknownTenant`); a malformed id or a non-origin redirect
base is `422`. `GET /v1/applications`, `GET /v1/applications/{key}`,
`PATCH /v1/applications/{key}` (name, kind, domain, allowed_redirect_bases) and
`DELETE /v1/applications/{key}` complete the registry surface; `tenant_id` is
immutable on `PATCH`.

**The security rule an application cannot break:** an application chooses *its
own* `allowed_redirect_bases`, domain and tenant at registration, and cannot
choose another tenant's realm or directory. A social start with
`application=acme-app` resolves `acme-app`'s tenant; a `redirect_base` from
another application is refused; a client_id/Origin pair that disagrees is
refused; and no create or update can move an application across tenants. The
staff surface is the only write path to that registry, and it is human-session
only.

## 7. Not implemented yet (future work)

Do not assume these exist; they are the Auth0-shaped pieces that are **not** in
this codebase:

- **Per-tenant social provider credentials.** `OAUTH_GOOGLE_*` /
  `OAUTH_GITHUB_*` and the seven endpoint overrides are deployment-wide
  ([`internal/config/config.go`](../internal/config/config.go),
  `buildSocial` in [`cmd/identity/main.go`](../cmd/identity/main.go)). Tenants
  are isolated in their users and connected accounts, not in which provider app
  they authenticate against.
- **Per-tenant branding.** No `tenants` branding columns, templates or
  per-tenant login UI exist; `OIDC_LOGIN_UI_URL` is deployment-wide
  ([`internal/oidc/loginui.go`](../internal/oidc/loginui.go)).
- **Per-tenant OIDC issuer.** `OIDC_ISSUER`, `OIDC_SIGNING_KEY` and
  `OIDC_SIGNING_KEY_ID` are one process-wide provider
  ([`internal/config/config.go`](../internal/config/config.go),
  [`internal/oidc/`](../internal/oidc)). `tenant_id` is signed into
  account-scoped tokens minted by `internal/oidc/mint.go`, but that is a claim
  about the caller, not a separate issuer.
- **A tenant administration HTTP API.** `tenants` is managed by migration or
  SQL; only `applications` has HTTP CRUD.

The shipped boundary is therefore **tenant-scoped identity data and request
resolution**, with deployment-wide provider configuration, branding and issuer.
