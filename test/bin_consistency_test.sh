#!/usr/bin/env bash
# Lightweight bin/ consistency check for identity. Never pushes or commits.
set -eo pipefail
cd "$(dirname "$0")/.."

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
ok() { printf 'ok: %s\n' "$*"; }

bash -n bin/publish || fail 'bin/publish syntax'
bash -n bin/deploy || fail 'bin/deploy syntax'
ok 'bash -n on modified scripts'

# The prod guard is closed by design; an unchosen platform must refuse.
if ./bin/publish --dry-run >/tmp/identity_noplatform.log 2>&1; then
  fail 'publish accepted a missing platform'
fi
grep -qi 'refusing to publish a host-arch image' /tmp/identity_noplatform.log || fail 'refusal message missing'
ok 'publish refuses an unchosen platform'

# Chosen prod platform resolves to linux/amd64.
out="$(./bin/publish --dry-run --platforms linux/amd64 2>&1)" || fail "prod dry-run failed: $out"
printf '%s\n' "$out" | grep -q -- '--platform linux/amd64' || fail 'prod dry-run did not select linux/amd64'
ok 'publish --dry-run --platforms linux/amd64'

# Explicit local opt-out keeps the host arch.
out="$(./bin/publish --dry-run --host-arch 2>&1)" || fail "host-arch dry-run failed: $out"
if printf '%s\n' "$out" | grep -q -- '--platform linux/amd64'; then fail 'host-arch still selected linux/amd64'; fi
ok 'publish --dry-run --host-arch keeps host arch'

# An explicit list without linux/amd64 is refused.
if ./bin/publish --dry-run --platforms linux/arm64 >/dev/null 2>&1; then fail 'arm64-only list accepted'; fi
ok 'publish refuses a list without linux/amd64'

# GHCR auth goes through the one shared helper; no PAT login guidance remains
# in the local publish path (the --sandbox stdin flow is intentionally kept).
grep -q 'ghcr-login' bin/publish || fail 'publish does not call the shared helper'
if grep -q 'echo "$GH_TOKEN" | docker login\|echo "$GH_TOKEN" | helm registry login\|gh auth login --with-token <' bin/publish; then
  fail 'publish still documents PAT-based login'
fi
ok 'publish delegates GHCR auth to the shared helper'

# Portable in-place manifest edit in bin/deploy.
if grep -q '^sed_inplace() {' bin/deploy; then
  eval "$(awk '/^sed_inplace\(\) \{/,/^\}/' bin/deploy)"
  tmp="$(mktemp)"
  printf '  targetRevision: old\n' > "$tmp"
  sed_inplace 's/targetRevision:.*/targetRevision: new/' "$tmp"
  grep -q 'targetRevision: new' "$tmp" || fail 'portable sed did not edit the manifest'
  rm -f "$tmp"
  ok 'portable sed_inplace edits a manifest on this host'
fi