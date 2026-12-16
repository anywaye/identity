//go:build ci_invariant

package chart

// The ESO wiring for the diagnostics client secret. The chart can only name
// a Secret and a key; a plain manifest in deploy/ must actually materialise
// that Secret, and the identity-secrets Application must sync that manifest.
// A missing resource entry, a renamed key or a placeholder ID leaves the
// provision Job reading an empty credential — and the chart's own render test
// cannot see it.
//
// This reads names, selectors and one non-secret Machine Identity ID. No
// secret value is asserted here: remoteRef.key is a key name, never a value,
// and the credential exists only in Infisical.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	diagnosticsAuthFile     = "infisical-diagnostics-auth.yaml"
	diagnosticsStoreFile    = "secretstore.yaml"
	diagnosticsExternalFile = "externalsecret.yaml"
	// The ESO reader Machine Identity ID. An identifier, not a credential.
	diagnosticsReaderID = "ec6fe071-f660-40fc-992b-3e40b9ae5a50"
)

func deployFile(t *testing.T, name string) string {
	t.Helper()
	root, err := resolveRoot()
	if err != nil {
		t.Fatalf("resolve root: %v", err)
	}
	return filepath.Join(root, "..", "deploy", name)
}

func mustParseDeploy(t *testing.T, name string) yamlMap {
	t.Helper()
	path := deployFile(t, name)
	doc, err := parseFile(path)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return doc
}

// TestTheDiagnosticsSecretIsWiredIntoTheIdentitySecretsApplication holds the
// kustomize seam: all three ESO manifests are resources of the Application
// whose path is deploy/, and the ksops generator for secret.yaml survives.
// An exact resource set means the next file is a decision, not an accident.
func TestTheDiagnosticsSecretIsWiredIntoTheIdentitySecretsApplication(t *testing.T) {
	k := mustParseDeploy(t, "kustomization.yaml")
	resources, err := childList(k, "resources")
	if err != nil {
		t.Fatalf("deploy/kustomization.yaml resources: %v", err)
	}
	want := map[string]bool{
		diagnosticsAuthFile:     true,
		diagnosticsStoreFile:    true,
		diagnosticsExternalFile: true,
	}
	for _, item := range resources {
		s, err := scalarString(item, "resources item")
		if err != nil {
			t.Fatalf("resources item: %v", err)
		}
		if !want[s] {
			t.Errorf("deploy/kustomization.yaml lists unexpected resource %q", s)
			continue
		}
		delete(want, s)
	}
	for name := range want {
		t.Errorf("deploy/kustomization.yaml does not list %q — the identity-secrets Application will not sync it", name)
	}

	generators, err := childList(k, "generators")
	if err != nil {
		t.Fatalf("deploy/kustomization.yaml generators: %v", err)
	}
	found := false
	for _, item := range generators {
		if s, err := scalarString(item, "generators item"); err == nil && s == "ksops-generator.yaml" {
			found = true
		}
	}
	if !found {
		t.Error("deploy/kustomization.yaml no longer has the ksops-generator.yaml generator — secret.yaml is SOPS-encrypted and kustomize cannot read it as a plain resource")
	}

	// The kustomization is only read if the Application still points at
	// deploy/ and lands in the identity namespace.
	app := mustParseDeploy(t, filepath.Join("gitops", "argocd-secret-application.yaml"))
	appSpec := mustChildMap(t, app, "spec")
	if got := mustChild(t, mustChildMap(t, appSpec, "source"), "path"); got != "deploy" {
		t.Errorf("identity-secrets Application source.path = %q, want deploy — it would not render these manifests", got)
	}
	if got := mustChild(t, mustChildMap(t, appSpec, "destination"), "namespace"); got != "identity" {
		t.Errorf("identity-secrets Application destination.namespace = %q, want identity", got)
	}
}

// TestTheDiagnosticsAuthSecretCarriesOnlyTheReaderID proves the one literal
// in these manifests is an ID, not a placeholder and not a credential.
func TestTheDiagnosticsAuthSecretCarriesOnlyTheReaderID(t *testing.T) {
	auth := mustParseDeploy(t, diagnosticsAuthFile)
	if got := mustChild(t, auth, "apiVersion"); got != "v1" {
		t.Errorf("auth apiVersion = %q, want v1", got)
	}
	if got := mustChild(t, auth, "kind"); got != "Secret" {
		t.Errorf("auth kind = %q, want Secret", got)
	}
	meta := mustChildMap(t, auth, "metadata")
	if got := mustChild(t, meta, "name"); got != "infisical-diagnostics-auth" {
		t.Errorf("auth metadata.name = %q", got)
	}
	if got := mustChild(t, meta, "namespace"); got != "identity" {
		t.Errorf("auth metadata.namespace = %q, want identity", got)
	}
	if got := mustChild(t, auth, "type"); got != "Opaque" {
		t.Errorf("auth type = %q, want Opaque", got)
	}
	stringData := mustChildMap(t, auth, "stringData")
	if len(stringData) != 1 {
		t.Errorf("auth stringData has %d keys, want only identityId", len(stringData))
	}
	if got := mustChild(t, stringData, "identityId"); got != diagnosticsReaderID {
		t.Errorf("auth stringData.identityId = %q, want the provisioned ESO reader ID %q — a placeholder would silently stop the Secret materialising", got, diagnosticsReaderID)
	}
}

// TestTheDiagnosticsSecretStoreReadsOnlyOpsProd validates the namespaced
// Infisical provider: host, Kubernetes Auth selector and the exact scope.
func TestTheDiagnosticsSecretStoreReadsOnlyOpsProd(t *testing.T) {
	store := mustParseDeploy(t, diagnosticsStoreFile)
	if got := mustChild(t, store, "apiVersion"); got != "external-secrets.io/v1" {
		t.Errorf("SecretStore apiVersion = %q, want external-secrets.io/v1", got)
	}
	if got := mustChild(t, store, "kind"); got != "SecretStore" {
		t.Errorf("SecretStore kind = %q, want SecretStore", got)
	}
	meta := mustChildMap(t, store, "metadata")
	if got := mustChild(t, meta, "name"); got != "infisical-identity" {
		t.Errorf("SecretStore metadata.name = %q, want infisical-identity", got)
	}
	if got := mustChild(t, meta, "namespace"); got != "identity" {
		t.Errorf("SecretStore metadata.namespace = %q, want identity", got)
	}

	infisical := mustChildMap(t, mustChildMap(t, mustChildMap(t, store, "spec"), "provider"), "infisical")
	if got := mustChild(t, infisical, "hostAPI"); got != "https://vault.anywaye.com" {
		t.Errorf("hostAPI = %q, want the self-hosted Infisical API", got)
	}
	selector := mustChildMap(t, mustChildMap(t, mustChildMap(t, infisical, "auth"), "kubernetesAuthCredentials"), "identityId")
	auth := mustParseDeploy(t, diagnosticsAuthFile)
	authMeta := mustChildMap(t, auth, "metadata")
	if got := mustChild(t, selector, "name"); got != mustChild(t, authMeta, "name") {
		t.Errorf("identityId selector name = %q, want the auth Secret's name %q", got, mustChild(t, authMeta, "name"))
	}
	if got := mustChild(t, selector, "key"); got != "identityId" {
		t.Errorf("identityId selector key = %q, want identityId", got)
	}

	scope := mustChildMap(t, infisical, "secretsScope")
	if got := mustChild(t, scope, "projectSlug"); got != "ops" {
		t.Errorf("projectSlug = %q, want ops — the diagnostics client secret lives in the ops project", got)
	}
	if got := mustChild(t, scope, "environmentSlug"); got != "prod" {
		t.Errorf("environmentSlug = %q, want prod", got)
	}
	if got := mustChild(t, scope, "secretsPath"); got != "/" {
		t.Errorf("secretsPath = %q, want /", got)
	}
}

// TestTheDiagnosticsExternalSecretMaterialisesTheChartReference is the seam
// that matters at runtime: the ExternalSecret's target and secretKey must be
// exactly what the production Application tells the chart to read, and its
// one data entry maps a remote KEY, never a value.
func TestTheDiagnosticsExternalSecretMaterialisesTheChartReference(t *testing.T) {
	external := mustParseDeploy(t, diagnosticsExternalFile)
	if got := mustChild(t, external, "apiVersion"); got != "external-secrets.io/v1" {
		t.Errorf("ExternalSecret apiVersion = %q, want external-secrets.io/v1", got)
	}
	if got := mustChild(t, external, "kind"); got != "ExternalSecret" {
		t.Errorf("ExternalSecret kind = %q, want ExternalSecret", got)
	}
	meta := mustChildMap(t, external, "metadata")
	if got := mustChild(t, meta, "namespace"); got != "identity" {
		t.Errorf("ExternalSecret metadata.namespace = %q, want identity", got)
	}
	wantTarget := mustChild(t, meta, "name")

	spec := mustChildMap(t, external, "spec")
	if got := mustChild(t, spec, "refreshInterval"); got != "1h" {
		t.Errorf("refreshInterval = %q, want 1h", got)
	}
	ref := mustChildMap(t, spec, "secretStoreRef")
	if got := mustChild(t, ref, "kind"); got != "SecretStore" {
		t.Errorf("secretStoreRef.kind = %q, want SecretStore", got)
	}
	storeMeta := mustChildMap(t, mustParseDeploy(t, diagnosticsStoreFile), "metadata")
	if got := mustChild(t, ref, "name"); got != mustChild(t, storeMeta, "name") {
		t.Errorf("secretStoreRef.name = %q, want the SecretStore's name %q", got, mustChild(t, storeMeta, "name"))
	}

	target := mustChildMap(t, spec, "target")
	if got := mustChild(t, target, "name"); got != wantTarget {
		t.Errorf("target.name = %q, want metadata.name %q", got, wantTarget)
	}
	// Orphan, not Merge: the target Secret does not pre-exist — nothing creates
	// diagnostics-identity-client before ESO runs — so Merge would fail with
	// SecretMissing. Orphan creates the target on first reconciliation and sets
	// no ownerReference, so it is never garbage-collected with this resource;
	// Retain makes deletion deliberately safe too. The explicit data mapping
	// is unchanged: still one entry, still a key name, never a value.
	if got := mustChild(t, target, "creationPolicy"); got != "Orphan" {
		t.Errorf("target.creationPolicy = %q, want Orphan — Merge cannot create a missing target Secret (SecretMissing)", got)
	}
	if got := mustChild(t, target, "deletionPolicy"); got != "Retain" {
		t.Errorf("target.deletionPolicy = %q, want Retain", got)
	}

	data, err := childList(spec, "data")
	if err != nil {
		t.Fatalf("spec.data: %v — one explicit entry is the control against pulling the whole path", err)
	}
	if len(data) != 1 {
		t.Fatalf("spec.data has %d entries, want exactly one — no dataFrom.find with regexp .*", len(data))
	}
	entry, err := listItemAsMap(data, 0, "spec.data[0]")
	if err != nil {
		t.Fatalf("spec.data[0]: %v", err)
	}
	if len(entry) != 2 {
		t.Errorf("data entry has %d keys, want only secretKey and remoteRef", len(entry))
	}
	secretKey := mustChild(t, entry, "secretKey")
	remoteRef := mustChildMap(t, entry, "remoteRef")
	if got := mustChild(t, remoteRef, "key"); got != "client_secret" {
		t.Errorf("remoteRef.key = %q, want the Infisical key name client_secret", got)
	}
	if len(remoteRef) != 1 {
		t.Errorf("remoteRef has %d keys, want only key — a value here would be a credential in git", len(remoteRef))
	}

	production := applicationHelmValues(t)
	pd := mustChildMap(t, production, "provisionDiagnostics")
	if got := mustChild(t, pd, "clientSecretSecretName"); got != wantTarget {
		t.Errorf("production provisionDiagnostics.clientSecretSecretName = %q, but ESO writes target %q — the Job would read a Secret nobody materialises", got, wantTarget)
	}
	if got := mustChild(t, pd, "clientSecretKey"); got != secretKey {
		t.Errorf("production provisionDiagnostics.clientSecretKey = %q, but ESO writes secretKey %q — the Job would read a key nobody writes", got, secretKey)
	}
}

// listItemAsMap is childList → listItem → yamlMap with the refusal preserved.
func listItemAsMap(l []any, i int, path string) (yamlMap, error) {
	v, err := listItem(l, i, path)
	if err != nil {
		return nil, err
	}
	m, ok := v.(yamlMap)
	if !ok {
		return nil, fmt.Errorf("%s is not a mapping", path)
	}
	return m, nil
}

// TestNoDiagnosticsESOManifestCarriesACredential is a deliberate, narrow
// literal scan: the only committed literal is the non-secret ID. A SOPS blob,
// a placeholder to be filled by hand and a PEM block each fail here.
func TestNoDiagnosticsESOManifestCarriesACredential(t *testing.T) {
	for _, name := range []string{diagnosticsAuthFile, diagnosticsStoreFile, diagnosticsExternalFile, "kustomization.yaml"} {
		data, err := os.ReadFile(deployFile(t, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		// Comments explain why a placeholder or SOPS blob must not appear;
		// they are not values. Scan only the YAML lines.
		var yamlLines []string
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			yamlLines = append(yamlLines, line)
		}
		content := strings.Join(yamlLines, "\n")
		for _, forbidden := range []string{"REPLACE_WITH", "ENC[", "BEGIN PRIVATE KEY", "sops:", "sops-version:"} {
			if strings.Contains(content, forbidden) {
				t.Errorf("%s contains %q in a YAML line — no secret value or placeholder belongs in a plain ESO manifest", name, forbidden)
			}
		}
	}
}
