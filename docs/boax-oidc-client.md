# The BOAX OIDC client (tunnel tokens)

This is the identity-side contract for the machine identity BOAX uses to mint
frp tunnel tokens. It is a **service principal**, not an `oidc_clients` row:
the latter is an interactive relying party with a generated 32–64 character id,
while this is a non-human credential whose id is fixed by configuration.

## Declared values

| Field | Value | Where it is fixed |
|---|---|---|
| `client_id` | `boax` | `oidc.BoaxClientID` |
| grant | `client_credentials` only | `servicePrincipalClient.GrantTypes()` |
| scopes | `tunnels:write` | `oidc.ScopeTunnelsWrite` |
| audiences | `boax`, `boax-session` | `oidc.AudienceBoax`, `oidc.AudienceBoaxSession` |
| token endpoint | `POST <issuer>/oidc/token` | the OIDC router |
| credential | HTTP Basic: `boax` / the injected secret | `internal/server/identitytoken.go` on the BOAX side |

The two audiences serve the two BOAX relays and are registered on the one
client id. BOAX chooses between them with the `audience` form field:

- **`boax`** — the shared relay's machine tunnel. The token carries
  `scope=tunnels:write`, `account_id`, `kind=service`, and `aud=boax`.
- **`boax-session`** — the per-sandbox session tunnel. `sandbox_id` is required
  and is signed into the token as a claim, so one sandbox cannot claim
  another's hostname. `ttl_seconds` is honoured and capped at one hour.

Everything else about audience handling is delegated to identity's existing
`Storage.ClientCredentialsTokenRequest`: an audience outside the registered set
is refused, a scope outside what THIS principal was registered for is refused,
and a `boax-session` request without a valid `sandbox_id` is refused.
The BOAX principal is pinned to `tunnels:write`; identity's other machine
identity use is the read-only `diagnostics:read` scope on the `harness`
audience (see README, "Diagnostics grants"). This document does not add a
second check.

## Issuer and JWKS

Published on the OIDC ingress (`auth.anywaye.com`); no credential is needed to
fetch either document:

- issuer: `https://auth.anywaye.com`
- discovery: `https://auth.anywaye.com/.well-known/openid-configuration`
- JWKS: `https://auth.anywaye.com/.well-known/jwks.json`

BOAX's `tunnel` and `sessionTunnel` config blocks name these as `identityIssuer`
and `jwksUrl`. frps uses `auth.method = oidc` with the same issuer and audience
and points its plugin ops at BOAX's `POST /v1/frp/plugin`.

## Repeatable provisioning

There is no dashboard click and no one-off seed. The path is a one-shot
command, the same shape as `identity migrate`:

```sh
identity provision-boax
```

It reads four variables from the environment:

| Variable | Kind | Meaning |
|---|---|---|
| `DATABASE_URL` | existing | the database to provision |
| `BOAX_CLIENT_SECRET` | **secret** | the client secret injected from Kubernetes |
| `BOAX_CLIENT_ACCOUNT_ID` | UUID | the account that owns the principal |
| `BOAX_CLIENT_CREATED_BY` | UUID | the user id recorded as creator |

`Ensure` is convergent:

- no row with `client_id=boax` → create it with the declared attributes and the
  SHA-256 digest of the injected secret, and record a
  `identity.service_principal.created` event;
- a live row with the same attributes and the same digest → no write, no event;
- a live row with the same attributes and a different digest → rotate the digest
  and record `identity.service_principal.rotated` (this is how putting a new
  value in the Secret reaches identity);
- a revoked or expired row, or one whose scopes/audiences drifted → **refuse**.
  This path never widens a credential or brings a dead one back.

An absent `BOAX_CLIENT_SECRET` is a supported disabled state: the command
prints one line saying provisioning is disabled and exits 0 without touching
the database. It never creates a row whose digest came from an empty string —
that digest is public and would be a usable credential.

The row is created with the table's maximum 365-day lifetime. Rotation replaces
the digest but not `created_at`, and the table caps `expires_at` at creation +
365 days, so a long-lived deployment must re-register before that date with a
new client id rather than expecting an indefinite extension. Revocation is via
the existing account API (`DELETE /v1/accounts/{accountID}/service-principals/{rowID}`);
re-provisioning refuses to resurrect it.

## Secret contract

The secret lives in a Kubernetes Secret named **`boax-identity-client`**, key
**`client-secret`**. It is never committed. Use a plain Secret created out of
band, or an ExternalSecret so the value lives in the cluster's secret store:

```yaml
# Example only — apply in the cluster where the secret store exists.
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: boax-identity-client
  namespace: identity        # identity's provision job reads it here
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: <cluster-secret-store>
    kind: ClusterSecretStore
  target:
    name: boax-identity-client
    creationPolicy: Owner
  data:
    - secretKey: client-secret
      remoteRef:
        key: anywaye/boax/identity-client
        property: client-secret
```

Identity's one-shot Job is **rendered by the chart**, not hand-applied:
`chart/templates/provision-boax-job.yaml` is a `batch/v1` Argo CD `PreSync`
hook with `hook-delete-policy: HookSucceeded` at sync-wave `1` — after the
migrate hook's wave 0, because provisioning writes to a table the migration
creates. It runs `["/app/service", "provision-boax"]` from the same pinned
image selection as the migrate Job (the publish workflow pins the digest;
without one the chart's tag renders). It loads `DATABASE_URL` from
`identity-secrets` with `envFrom`, and carries the two UUIDs as plain `env`
values.

The Job is off by default. Production opts in through the Application's
`helm.values` (`deploy/gitops/argocd-application.yaml`):

```yaml
provisionBoax:
  enabled: true
  accountID: "d0ad6c19-8257-4fdb-be39-138df1d7b57c"   # borecollins account
  createdBy: "96e70497-ae54-4ebb-a403-f4517e1fba54"   # borecollins@gmail.com
  clientSecretSecretName: boax-identity-client
  clientSecretKey: client-secret
  backoffLimit: 1
```

The chart defaults for the Secret name and key are already
`boax-identity-client` / `client-secret`; the Application repeats them so the
production values are complete. The template reads those two values to build
the `valueFrom.secretKeyRef` — the credential is never inlined. `enabled: true`
without either UUID is a **render failure**, not a Job with empty identifiers.
The two UUIDs are identifiers, not secrets, so they may live in a values file.

## How BOAX references the same secret

No change is made to the BOAX repository here. BOAX already reads its client
secret from an environment variable named by config; point that name at the
same Kubernetes Secret key:

```yaml
# BOAX's config (in its own repo/namespace)
sessionTunnel:
  identityIssuer: "https://auth.anywaye.com"
  jwksUrl: "https://auth.anywaye.com/.well-known/jwks.json"
  audience: "boax"                       # or "boax-session" for per-sandbox tokens
  servicePrincipalId: "boax"
  servicePrincipalSecretEnv: "BOAX_SESSION_TUNNEL_CLIENT_SECRET"
```

In BOAX's Deployment:

```yaml
- name: BOAX_SESSION_TUNNEL_CLIENT_SECRET
  valueFrom:
    secretKeyRef:
      name: boax-identity-client
      key: client-secret
```

`internal/server/identitytoken.go` then posts `grant_type=client_credentials`,
`audience`, `scope=tunnels:write`, `sandbox_id` and `ttl_seconds` to
`<identityIssuer>/oidc/token` with HTTP Basic auth using `servicePrincipalId`
and that secret. A rotated Secret value is picked up by both sides: identity
rotates the digest on its next `provision-boax`, BOAX reads the new value from
the same key.