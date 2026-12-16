//go:build ci_invariant

package chart

// The provision-diagnostics Job's render proof. It mirrors the BOAX Job's
// tests and holds the same contract: a gated PreSync hook after migrate, the
// one-shot command, the credential read from a Secret by reference, and the
// two UUIDs as plain values. The chart ships the Job off; production opts in
// through deploy/gitops/argocd-application.yaml, and the last test here holds
// that seam by rendering the production values.

import (
	"strings"
	"testing"
)

const provisionDiagnosticsTemplate = "templates/provision-diagnostics-job.yaml"

// Test UUIDs and Secret names are not the production ones: a template that
// hardcoded a real value would pass a test comparing against it.
const (
	diagnosticsTestAccountID = "11111111-2222-4333-8444-666666666666"
	diagnosticsTestCreatorID = "aaaaaaaa-bbbb-4ccc-8ddd-ffffffffffff"
	diagnosticsTestSecret    = "test-diagnostics-client-secret"
	diagnosticsTestSecretKey = "test-diagnostics-secret-key"
)

func diagnosticsProvisionValues(t *testing.T, enabled bool, accountID, createdBy string) yamlMap {
	t.Helper()
	values := mustParse(t, chartRoot(t), "values.yaml")
	pd, err := childMap(values, "provisionDiagnostics")
	if err != nil {
		t.Fatalf("values.yaml provisionDiagnostics block: %v", err)
	}
	pd["enabled"] = enabled
	pd["accountID"] = accountID
	pd["createdBy"] = createdBy
	return values
}

func renderedProvisionDiagnostics(t *testing.T, values yamlMap) (string, yamlMap) {
	t.Helper()
	out, err := render(t, provisionDiagnosticsTemplate, values)
	if err != nil {
		t.Fatalf("render %s: %v\n%s", provisionDiagnosticsTemplate, err, out)
	}
	doc, err := parseBytes("rendered provision-diagnostics Job", []byte(out))
	if err != nil {
		t.Fatalf("parse the rendered provision-diagnostics Job: %v\n%s", err, out)
	}
	return out, doc
}

func TestProvisionDiagnosticsJobRendersTheContractWhenEnabled(t *testing.T) {
	values := diagnosticsProvisionValues(t, true, diagnosticsTestAccountID, diagnosticsTestCreatorID)
	pd := mustChildMap(t, values, "provisionDiagnostics")
	// Override the Secret's name and key: a template that hardcoded the
	// defaults would agree with them without reading them.
	pd["clientSecretSecretName"] = diagnosticsTestSecret
	pd["clientSecretKey"] = diagnosticsTestSecretKey
	pd["backoffLimit"] = "7"

	out, doc := renderedProvisionDiagnostics(t, values)

	metadata := mustChildMap(t, doc, "metadata")
	if got := mustChild(t, metadata, "name"); got != "identity-provision-diagnostics" {
		t.Errorf("Job name = %q, want identity-provision-diagnostics", got)
	}
	annotations := mustChildMap(t, metadata, "annotations")
	if hook := mustChild(t, annotations, "argocd.argoproj.io/hook"); hook != "PreSync" {
		t.Errorf("hook = %q, want PreSync — provisioning must run before the new pod deploys", hook)
	}
	if policy := mustChild(t, annotations, "argocd.argoproj.io/hook-delete-policy"); policy != "HookSucceeded" {
		t.Errorf("hook-delete-policy = %q, want HookSucceeded", policy)
	}
	if wave := mustChild(t, annotations, "argocd.argoproj.io/sync-wave"); wave != "1" {
		t.Errorf("sync-wave = %q, want 1 — the migrate hook is wave 0", wave)
	}

	spec := mustChildMap(t, doc, "spec")
	if backoff := mustChild(t, spec, "backoffLimit"); backoff != "7" {
		t.Errorf("backoffLimit = %q, want 7 read from values", backoff)
	}
	if want := `command: ["/app/service", "provision-diagnostics"]`; !strings.Contains(out, want) {
		t.Errorf("the rendered Job does not carry %q", want)
	}

	podSpec := mustChildMap(t, mustChildMap(t, spec, "template"), "spec")
	container := mustListItem(t, mustChildList(t, podSpec, "containers"), 0, "containers[0]")
	secretRef := mustChildMap(t, mustListItem(t, mustChildList(t, container, "envFrom"), 0, "envFrom[0]"), "secretRef")
	if name := mustChild(t, secretRef, "name"); name != "identity-secrets" {
		t.Errorf("envFrom secretRef.name = %q, want identity-secrets for DATABASE_URL", name)
	}

	envs := mustChildList(t, container, "env")
	secretEnv := envByName(t, envs, "DIAGNOSTICS_CLIENT_SECRET")
	keyRef := mustChildMap(t, mustChildMap(t, secretEnv, "valueFrom"), "secretKeyRef")
	if name := mustChild(t, keyRef, "name"); name != diagnosticsTestSecret {
		t.Errorf("DIAGNOSTICS_CLIENT_SECRET secretKeyRef.name = %q, want %q", name, diagnosticsTestSecret)
	}
	if key := mustChild(t, keyRef, "key"); key != diagnosticsTestSecretKey {
		t.Errorf("DIAGNOSTICS_CLIENT_SECRET secretKeyRef.key = %q, want %q", key, diagnosticsTestSecretKey)
	}
	if _, err := child(secretEnv, "value"); err == nil {
		t.Error("DIAGNOSTICS_CLIENT_SECRET has a literal value — a credential in git; it must be a secretKeyRef")
	}
	if got := mustChild(t, envByName(t, envs, "DIAGNOSTICS_CLIENT_ACCOUNT_ID"), "value"); got != diagnosticsTestAccountID {
		t.Errorf("DIAGNOSTICS_CLIENT_ACCOUNT_ID = %q, want %q", got, diagnosticsTestAccountID)
	}
	if got := mustChild(t, envByName(t, envs, "DIAGNOSTICS_CLIENT_CREATED_BY"), "value"); got != diagnosticsTestCreatorID {
		t.Errorf("DIAGNOSTICS_CLIENT_CREATED_BY = %q, want %q", got, diagnosticsTestCreatorID)
	}
}

func TestProvisionDiagnosticsJobIsOmittedWhenDisabled(t *testing.T) {
	out, err := render(t, provisionDiagnosticsTemplate, diagnosticsProvisionValues(t, false, "", ""))
	if err != nil {
		t.Fatalf("a disabled render must be clean even without UUIDs: %v\n%s", err, out)
	}
	if strings.TrimSpace(out) != "" {
		t.Errorf("a disabled render produced %d bytes — the Job must be gated off:\n%s", len(out), out)
	}
	for _, forbidden := range []string{"kind: Job", "provision-diagnostics", "DIAGNOSTICS_CLIENT_SECRET"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("a disabled render still contains %q", forbidden)
		}
	}

	values := mustParse(t, chartRoot(t), "values.yaml")
	pd := mustChildMap(t, values, "provisionDiagnostics")
	if got := mustChild(t, pd, "enabled"); got != "false" {
		t.Errorf("values.yaml provisionDiagnostics.enabled = %q, want false — the Job is opt-in", got)
	}
}

func TestProvisionDiagnosticsJobRefusesEnabledWithoutUUIDs(t *testing.T) {
	for _, tc := range []struct {
		name      string
		accountID string
		createdBy string
		wantField string
	}{
		{"no account id", "", diagnosticsTestCreatorID, "accountID"},
		{"no created by", diagnosticsTestAccountID, "", "createdBy"},
		{"neither", "", "", "accountID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := render(t, provisionDiagnosticsTemplate,
				diagnosticsProvisionValues(t, true, tc.accountID, tc.createdBy))
			if err == nil {
				t.Fatalf("rendered a Job with accountID=%q createdBy=%q instead of refusing:\n%s",
					tc.accountID, tc.createdBy, out)
			}
			if out != "" {
				t.Errorf("the refused render produced %d bytes of document as well as an error", len(out))
			}
			if !strings.Contains(err.Error(), tc.wantField) {
				t.Errorf("the refusal does not name %q: %v", tc.wantField, err)
			}
		})
	}
}

// TestTheProductionApplicationOptsDiagnosticsIn closes the seam between a
// chart that CAN render the Job and the manifest that actually enables it.
// The chart's own defaults are off on purpose; without this block in the
// production Application no principal is ever provisioned in prod. The
// Secret named here is materialised by ESO from Infisical (ops/prod/), never
// committed — the two UUIDs and the Secret name/key are identifiers.
func TestTheProductionApplicationOptsDiagnosticsIn(t *testing.T) {
	production := applicationHelmValues(t)
	pd := mustChildMap(t, production, "provisionDiagnostics")

	// The two one-shot Jobs and the error-reporting DSN coexist in one
	// values block: adding this opt-in must not drop what was already there.
	if got := mustChild(t, mustChildMap(t, production, "provisionBoax"), "enabled"); got != "true" {
		t.Errorf("production provisionBoax.enabled = %q, want true — the BOAX opt-in must survive the diagnostics one", got)
	}
	if _, err := child(mustChildMap(t, production, "env"), "IDENTITY_ERROR_REPORTING_DSN"); err != nil {
		t.Errorf("production env lost IDENTITY_ERROR_REPORTING_DSN: %v", err)
	}

	if got := mustChild(t, pd, "enabled"); got != "true" {
		t.Errorf("production provisionDiagnostics.enabled is %q, want %q — without the opt-in the chart renders no Job and the diagnostics principal is never provisioned", got, "true")
	}
	if got := mustChild(t, pd, "accountID"); got != "d0ad6c19-8257-4fdb-be39-138df1d7b57c" {
		t.Errorf("production provisionDiagnostics.accountID is %q — the borecollins account owns the principal", got)
	}
	if got := mustChild(t, pd, "createdBy"); got != "96e70497-ae54-4ebb-a403-f4517e1fba54" {
		t.Errorf("production provisionDiagnostics.createdBy is %q — the borecollins@gmail.com user is recorded as creator", got)
	}
	if got := mustChild(t, pd, "clientSecretSecretName"); got != "diagnostics-identity-client" {
		t.Errorf("production provisionDiagnostics.clientSecretSecretName is %q, want %q — ESO materialises this Secret from Infisical", got, "diagnostics-identity-client")
	}
	if got := mustChild(t, pd, "clientSecretKey"); got != "client-secret" {
		t.Errorf("production provisionDiagnostics.clientSecretKey is %q, want %q", got, "client-secret")
	}

	// Apply the production values on top of the chart's defaults and render.
	values := mustParse(t, chartRoot(t), "values.yaml")
	values["provisionDiagnostics"] = pd
	out, err := render(t, provisionDiagnosticsTemplate, values)
	if err != nil {
		t.Fatalf("the production values must render a Job: %v", err)
	}
	for _, want := range []string{
		"argocd.argoproj.io/hook: PreSync",
		`command: ["/app/service", "provision-diagnostics"]`,
		`value: "d0ad6c19-8257-4fdb-be39-138df1d7b57c"`,
		`value: "96e70497-ae54-4ebb-a403-f4517e1fba54"`,
		"name: diagnostics-identity-client",
		"key: client-secret",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the production render does not carry %q:\n%s", want, out)
		}
	}
}

func TestProvisionDiagnosticsJobUsesThePinnedImageSelection(t *testing.T) {
	values := diagnosticsProvisionValues(t, true, diagnosticsTestAccountID, diagnosticsTestCreatorID)
	image := mustChildMap(t, values, "image")
	repository := mustChild(t, image, "repository")
	digest := mustChild(t, image, "digest")
	tag := mustChild(t, image, "tag")

	t.Run("the committed digest reaches the rendered image", func(t *testing.T) {
		out, err := render(t, provisionDiagnosticsTemplate, values)
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		if want := repository + "@" + digest; !strings.Contains(out, "image: \""+want+"\"") {
			t.Errorf("the rendered Job does not carry %q", want)
		}
	})

	t.Run("no digest renders the committed tag", func(t *testing.T) {
		delete(image, "digest")
		out, err := render(t, provisionDiagnosticsTemplate, values)
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		if want := repository + ":" + tag; !strings.Contains(out, "image: \""+want+"\"") {
			t.Errorf("the rendered Job does not carry %q", want)
		}
	})

	t.Run("a malformed digest is refused", func(t *testing.T) {
		image["digest"] = "not-a-digest"
		out, err := render(t, provisionDiagnosticsTemplate, values)
		if err == nil {
			t.Fatalf("rendered a malformed digest instead of refusing:\n%s", out)
		}
		if !strings.Contains(err.Error(), "image.digest") {
			t.Errorf("the refusal does not name image.digest: %v", err)
		}
	})
}
