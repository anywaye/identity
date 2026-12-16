//go:build ci_invariant

package chart

// The provision-boax Job's render proof. `chart_test.go` reads the chart as
// files; this file renders the gated Job the way `render_test.go` renders the
// Deployment, and holds it to the contract docs/boax-oidc-client.md declares:
// a PreSync hook that runs after the migrate hook, the one-shot binary, the
// injected credential read from a Secret, and the two UUIDs read as plain
// values.
//
// ## Why a render rather than a file read
//
// The whole of this Job is conditional: `enabled` gates the document and two
// `fail`s gate the identifiers. A file read can only see that the strings are
// present; it cannot tell whether a disabled render emits an empty document
// or whether an enabled render without identifiers is refused. Both are
// properties of the render, so both are asserted here.
//
// ## Why the values are built as typed maps
//
// The YAML reader turns every scalar into a string, and a non-empty string is
// TRUTHY to text/template — a parsed `enabled: false` would render the Job.
// provisionValues sets the gate as a real bool, which is what Helm parses it
// as, so a disabled case proves the gate rather than the reader's quirk.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const provisionBoaxTemplate = "templates/provision-boax-job.yaml"

// Test UUIDs and Secret names are deliberately NOT the production ones: a
// template that hardcoded the real values would pass a test that compared
// against them. These prove the rendered Job reads what it is handed.
const (
	boaxTestAccountID = "11111111-2222-4333-8444-555555555555"
	boaxTestCreatorID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	boaxTestSecret    = "test-boax-client-secret"
	boaxTestSecretKey = "test-client-secret-key"
)

// provisionValues returns the committed values with the provisionBoax block
// set from the arguments. The booleans are real bools for the reason above.
func provisionValues(t *testing.T, enabled bool, accountID, createdBy string) yamlMap {
	t.Helper()
	values := mustParse(t, chartRoot(t), "values.yaml")
	pb, err := childMap(values, "provisionBoax")
	if err != nil {
		t.Fatalf("values.yaml provisionBoax block: %v", err)
	}
	pb["enabled"] = enabled
	pb["accountID"] = accountID
	pb["createdBy"] = createdBy
	return values
}

// renderedProvisionBoax renders the Job, failing the test on a refusal: the
// refusal cases live in TestProvisionBoaxJobRefusesEnabledWithoutUUIDs.
func renderedProvisionBoax(t *testing.T, values yamlMap) (string, yamlMap) {
	t.Helper()
	out, err := render(t, provisionBoaxTemplate, values)
	if err != nil {
		t.Fatalf("render %s: %v\n%s", provisionBoaxTemplate, err, out)
	}
	doc, err := parseBytes("rendered provision-boax Job", []byte(out))
	if err != nil {
		t.Fatalf("parse the rendered provision-boax Job: %v\n%s", err, out)
	}
	return out, doc
}

// envByName finds one item of the container's `env` list by its name.
func envByName(t *testing.T, envs []any, name string) yamlMap {
	t.Helper()
	for _, item := range envs {
		m, ok := item.(yamlMap)
		if !ok {
			continue
		}
		v, err := child(m, "name")
		if err != nil {
			continue
		}
		if v == name {
			return m
		}
	}
	t.Fatalf("env %q not found in the rendered Job", name)
	return nil
}

// TestProvisionBoaxJobRendersTheContractWhenEnabled holds what an enabled
// Job actually contains: the two Argo hooks, the sync wave that puts it
// after the migrate hook, the one-shot command, the Secret-backed credential,
// the two UUIDs, and the backoff limit read from values rather than baked in.
func TestProvisionBoaxJobRendersTheContractWhenEnabled(t *testing.T) {
	values := provisionValues(t, true, boaxTestAccountID, boaxTestCreatorID)
	pb := mustChildMap(t, values, "provisionBoax")
	// Override the Secret's name and key too: a template that hardcoded
	// the documented defaults would agree with them without reading them.
	pb["clientSecretSecretName"] = boaxTestSecret
	pb["clientSecretKey"] = boaxTestSecretKey
	pb["backoffLimit"] = "7"

	out, doc := renderedProvisionBoax(t, values)

	metadata := mustChildMap(t, doc, "metadata")
	annotations := mustChildMap(t, metadata, "annotations")
	if hook := mustChild(t, annotations, "argocd.argoproj.io/hook"); hook != "PreSync" {
		t.Errorf("hook is %q, want %q — provisioning must run as an Argo PreSync hook, before the new pod deploys",
			hook, "PreSync")
	}
	if policy := mustChild(t, annotations, "argocd.argoproj.io/hook-delete-policy"); policy != "HookSucceeded" {
		t.Errorf("hook-delete-policy is %q, want %q — a completed Job must be deleted so a later sync is not blocked by its name",
			policy, "HookSucceeded")
	}
	if wave := mustChild(t, annotations, "argocd.argoproj.io/sync-wave"); wave != "1" {
		t.Errorf("sync-wave is %q, want %q — the migrate hook has no wave (0), so provisioning must be later or the binary runs against an unmigrated schema",
			wave, "1")
	}

	spec := mustChildMap(t, doc, "spec")
	if backoff := mustChild(t, spec, "backoffLimit"); backoff != "7" {
		t.Errorf("backoffLimit is %q, want %q — it is read from values, not baked into the template",
			backoff, "7")
	}

	// The command is an inline flow sequence, which this reader treats as a
	// scalar; assert it on the rendered text rather than pretending to parse
	// it as a list.
	if !strings.Contains(out, `command: ["/app/service", "provision-boax"]`) {
		t.Errorf("the rendered Job does not run the one-shot command %q", `["/app/service", "provision-boax"]`)
	}

	podSpec := mustChildMap(t, mustChildMap(t, spec, "template"), "spec")
	containers := mustChildList(t, podSpec, "containers")
	container := mustListItem(t, containers, 0, "spec.template.spec.containers[0]")

	envFrom := mustChildList(t, container, "envFrom")
	secretRef := mustChildMap(t, mustListItem(t, envFrom, 0, "envFrom[0]"), "secretRef")
	if name := mustChild(t, secretRef, "name"); name != "identity-secrets" {
		t.Errorf("envFrom secretRef.name is %q, want %q — the DATABASE_URL secret is loaded by reference, envFrom the service's own secret",
			name, "identity-secrets")
	}

	envs := mustChildList(t, container, "env")

	secretEnv := envByName(t, envs, "BOAX_CLIENT_SECRET")
	valueFrom := mustChildMap(t, secretEnv, "valueFrom")
	keyRef := mustChildMap(t, valueFrom, "secretKeyRef")
	if name := mustChild(t, keyRef, "name"); name != boaxTestSecret {
		t.Errorf("BOAX_CLIENT_SECRET secretKeyRef.name is %q, want %q — the Secret's name is a value, not a hardcoded string",
			name, boaxTestSecret)
	}
	if key := mustChild(t, keyRef, "key"); key != boaxTestSecretKey {
		t.Errorf("BOAX_CLIENT_SECRET secretKeyRef.key is %q, want %q — the key is a value, not a hardcoded string",
			key, boaxTestSecretKey)
	}
	if _, err := child(secretEnv, "value"); err == nil {
		t.Error("BOAX_CLIENT_SECRET has a literal `value` — a credential in a values file is a credential in git; it must be a valueFrom.secretKeyRef")
	}

	if got := mustChild(t, envByName(t, envs, "BOAX_CLIENT_ACCOUNT_ID"), "value"); got != boaxTestAccountID {
		t.Errorf("BOAX_CLIENT_ACCOUNT_ID is %q, want %q — the owning account UUID is a plain value", got, boaxTestAccountID)
	}
	if got := mustChild(t, envByName(t, envs, "BOAX_CLIENT_CREATED_BY"), "value"); got != boaxTestCreatorID {
		t.Errorf("BOAX_CLIENT_CREATED_BY is %q, want %q — the creator user UUID is a plain value", got, boaxTestCreatorID)
	}
}

// TestProvisionBoaxJobIsOmittedWhenDisabled holds the off-by-default gate:
// a default (disabled) render is an empty document, so no hook, no Job and no
// identifier reaches the cluster. It also proves the identifier `fail`s are
// INSIDE the gate — a disabled render with empty UUIDs must not refuse.
func TestProvisionBoaxJobIsOmittedWhenDisabled(t *testing.T) {
	out, err := render(t, provisionBoaxTemplate, provisionValues(t, false, "", ""))
	if err != nil {
		t.Fatalf("a disabled provisionBoax must render cleanly even without UUIDs; got: %v\n%s", err, out)
	}
	if strings.TrimSpace(out) != "" {
		t.Errorf("a disabled render produced %d bytes of document — the Job must be gated off by .Values.provisionBoax.enabled:\n%s", len(out), out)
	}
	for _, forbidden := range []string{"kind: Job", "provision-boax", "BOAX_CLIENT_SECRET"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("a disabled render still contains %q", forbidden)
		}
	}

	// The shipped default is disabled, and that default is what a fresh
	// clone renders before the production Application opts in.
	values := mustParse(t, chartRoot(t), "values.yaml")
	pb := mustChildMap(t, values, "provisionBoax")
	if got := mustChild(t, pb, "enabled"); got != "false" {
		t.Errorf("values.yaml provisionBoax.enabled is %q, want %q — the Job is opt-in", got, "false")
	}
}

// TestProvisionBoaxJobRefusesEnabledWithoutUUIDs holds the refusal: enabling
// the Job without the account or creator UUID renders a row whose identifiers
// are empty, so the principal would be owned by nobody and recorded as
// created by nobody. Refuse at render rather than deploy a bad row.
func TestProvisionBoaxJobRefusesEnabledWithoutUUIDs(t *testing.T) {
	for _, tc := range []struct {
		name      string
		accountID string
		createdBy string
		wantField string
	}{
		{"no account id", "", boaxTestCreatorID, "accountID"},
		{"no created by", boaxTestAccountID, "", "createdBy"},
		{"neither", "", "", "accountID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := render(t, provisionBoaxTemplate, provisionValues(t, true, tc.accountID, tc.createdBy))
			if err == nil {
				t.Fatalf("rendered a Job with accountID=%q createdBy=%q instead of refusing it:\n%s",
					tc.accountID, tc.createdBy, out)
			}
			if out != "" {
				t.Errorf("the refused render produced %d bytes of document as well as the error — a refusal renders nothing", len(out))
			}
			if !strings.Contains(err.Error(), tc.wantField) {
				t.Errorf("the refusal does not name %q: %v", tc.wantField, err)
			}
		})
	}
}

// TestProvisionBoaxJobUsesThePinnedImageSelection holds the other half of the
// DONE contract: the Job chooses its image exactly as the migrate Job does,
// by digest when values carry one and by tag when they do not, and refuses a
// digest that is not the registry's grammar.
func TestProvisionBoaxJobUsesThePinnedImageSelection(t *testing.T) {
	values := provisionValues(t, true, boaxTestAccountID, boaxTestCreatorID)
	image := mustChildMap(t, values, "image")
	repository := mustChild(t, image, "repository")
	digest := mustChild(t, image, "digest")
	tag := mustChild(t, image, "tag")

	t.Run("the committed digest reaches the rendered image", func(t *testing.T) {
		out, err := render(t, provisionBoaxTemplate, values)
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		if want := repository + "@" + digest; !strings.Contains(out, "image: \""+want+"\"") {
			t.Errorf("the rendered Job does not carry %q — the same digest branch as the migrate Job must apply here", want)
		}
	})

	t.Run("no digest renders the committed tag", func(t *testing.T) {
		delete(image, "digest")
		out, err := render(t, provisionBoaxTemplate, values)
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		if want := repository + ":" + tag; !strings.Contains(out, "image: \""+want+"\"") {
			t.Errorf("the rendered Job does not carry %q — with no digest it must render the tag path", want)
		}
	})

	t.Run("a malformed digest is refused", func(t *testing.T) {
		image["digest"] = "not-a-digest"
		out, err := render(t, provisionBoaxTemplate, values)
		if err == nil {
			t.Fatalf("rendered a malformed digest instead of refusing it:\n%s", out)
		}
		if !strings.Contains(err.Error(), "image.digest") {
			t.Errorf("the refusal does not name image.digest: %v", err)
		}
	})
}

// applicationHelmValues reads the `helm.values: |` block out of the
// production Application manifest. The chart's YAML reader treats a block
// scalar as one opaque value (the checks that read the Application need the
// keys after it, not the values inside it), so this extracts and dedents the
// block before handing it back to that same reader. No match, or more than
// one, is an error: a check over an empty set agrees with a missing value.
func applicationHelmValues(t *testing.T) yamlMap {
	t.Helper()
	root, err := resolveRoot()
	if err != nil {
		t.Fatalf("resolve chart root: %v", err)
	}
	path := filepath.Join(root, "..", "deploy", "gitops", "argocd-application.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var block []string
	indent := -1
	seen := 0
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimLeft(line, " \t")
		lead := len(line) - len(trimmed)
		if indent < 0 {
			if trimmed == "values: |" {
				indent = lead
				seen++
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if lead <= indent {
			break
		}
		block = append(block, line)
	}
	if seen != 1 {
		t.Fatalf("found %d helm.values blocks in %s, want 1 — the production values are the opt-in this test renders", seen, path)
	}
	if len(block) == 0 {
		t.Fatalf("helm.values in %s is empty", path)
	}

	// The block's content is indented past the `values:` key; dedent by the
	// least indented line so parseBytes sees a document starting at column 0.
	minIndent := -1
	for _, line := range block {
		lead := len(line) - len(strings.TrimLeft(line, " \t"))
		if minIndent < 0 || lead < minIndent {
			minIndent = lead
		}
	}
	for i, line := range block {
		block[i] = line[minIndent:]
	}
	doc, err := parseBytes("production helm.values", []byte(strings.Join(block, "\n")))
	if err != nil {
		t.Fatalf("parse production helm.values: %v", err)
	}
	return doc
}

// TestTheProductionApplicationOptsTheProvisionJobIn closes the seam between
// a chart that CAN render the Job and the manifest that actually enables it.
// It checks the production values themselves and then renders the chart with
// them, because a value nobody reads is only ever proven unread by rendering.
func TestTheProductionApplicationOptsTheProvisionJobIn(t *testing.T) {
	production := applicationHelmValues(t)
	pb := mustChildMap(t, production, "provisionBoax")

	if got := mustChild(t, pb, "enabled"); got != "true" {
		t.Errorf("production provisionBoax.enabled is %q, want %q — without the opt-in the chart renders no Job and the principal is never provisioned", got, "true")
	}
	if got := mustChild(t, pb, "accountID"); got != "d0ad6c19-8257-4fdb-be39-138df1d7b57c" {
		t.Errorf("production provisionBoax.accountID is %q — the borecollins account owns the principal", got)
	}
	if got := mustChild(t, pb, "createdBy"); got != "96e70497-ae54-4ebb-a403-f4517e1fba54" {
		t.Errorf("production provisionBoax.createdBy is %q — the borecollins@gmail.com user is recorded as creator", got)
	}
	if got := mustChild(t, pb, "clientSecretSecretName"); got != "boax-identity-client" {
		t.Errorf("production provisionBoax.clientSecretSecretName is %q, want %q", got, "boax-identity-client")
	}
	if got := mustChild(t, pb, "clientSecretKey"); got != "client-secret" {
		t.Errorf("production provisionBoax.clientSecretKey is %q, want %q", got, "client-secret")
	}

	// Apply the production values on top of the chart's defaults and render.
	// The Application's values are strings here (the reader makes every
	// scalar one), and a non-empty string is truthy to text/template, which
	// is also how Helm sees `enabled: true` once it parses a bool.
	values := mustParse(t, chartRoot(t), "values.yaml")
	values["provisionBoax"] = pb
	out, err := render(t, provisionBoaxTemplate, values)
	if err != nil {
		t.Fatalf("the production values must render a Job: %v", err)
	}
	for _, want := range []string{
		"argocd.argoproj.io/hook: PreSync",
		`command: ["/app/service", "provision-boax"]`,
		`value: "d0ad6c19-8257-4fdb-be39-138df1d7b57c"`,
		`value: "96e70497-ae54-4ebb-a403-f4517e1fba54"`,
		"name: boax-identity-client",
		"key: client-secret",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the production render does not carry %q:\n%s", want, out)
		}
	}
}
