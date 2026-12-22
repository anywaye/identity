package oauth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"github.com/anywaye/identity/internal/platform/id"
)

// StateSeparator joins the provider name to the random token inside a state.
//
// It is a character that cannot appear in either part: a provider name is a bare
// lowercase word from the registry, and the token is base64url.
const StateSeparator = "."

const stateBytes = 32

// stateProjectMarker is the first payload byte after the random prefix of a
// state minted by NewStateWithProject. A base-only state has no marker: its
// suffix is a validated origin, which always begins with "http". So the marker
// cannot collide with a base this service would ever issue, and a project state
// can never be read back as a base-only one.
const stateProjectMarker byte = 0x02

// stateApplicationMarker is the payload marker for a sealed state that carries
// the application key, its tenant id and the chosen redirect base together.
const stateApplicationMarker byte = 0x03

// maxStateProjectBytes is what the one-byte project length in the payload can
// express. Configuration validates the key further; this is the encoding limit.
const maxStateProjectBytes = 255

// NewState returns a CSRF state value bound to provider.
//
// It takes no clock and no store, deliberately: the expiry is the cookie's
// Max-Age, which the handler sets from StateTTL, and the value itself has to be
// reproducible nowhere else. A state that could be recomputed from a timestamp
// would be forgeable by anyone who guessed the timestamp.
func NewState(provider string) (string, error) {
	if provider == "" {
		return "", fmt.Errorf("oauth state needs a provider, got %q", provider)
	}

	raw := make([]byte, stateBytes)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", fmt.Errorf("reading random bytes for an oauth state: %w", err)
	}

	return provider + StateSeparator + base64.RawURLEncoding.EncodeToString(raw), nil
}

// NewStateWithBase mints a state whose value also carries the redirect origin
// the browser chose at the start of the flow.
//
// The base is APPENDED to the same 32 random bytes NewState uses, and the whole
// payload is base64url-encoded, so the separator rule in splitState is
// untouched and VerifyState keeps comparing the exact string it issued. The
// random prefix keeps the whole value unguessable; the callback still checks
// the recovered base against the allow-list, because a state is sent through a
// browser and is not a bearer of authority on its own.
func NewStateWithBase(provider, base string) (string, error) {
	if provider == "" {
		return "", fmt.Errorf("oauth state needs a provider, got %q", provider)
	}

	payload := make([]byte, stateBytes, stateBytes+len(base))
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		return "", fmt.Errorf("reading random bytes for an oauth state: %w", err)
	}
	payload = append(payload, base...)

	return provider + StateSeparator + base64.RawURLEncoding.EncodeToString(payload), nil
}

// BaseFromState reads back the redirect origin carried by NewStateWithBase.
//
// A state minted before this option existed has no suffix, and a malformed one
// has no meaning: both answer false so the caller falls back to the configured
// base or refuses, rather than treating attacker-controlled bytes as an origin.
func BaseFromState(value string) (string, bool) {
	_, token, ok := splitState(value)
	if !ok {
		return "", false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) <= stateBytes {
		return "", false
	}
	if decoded[stateBytes] == stateProjectMarker || decoded[stateBytes] == stateApplicationMarker {
		return "", false
	}
	return string(decoded[stateBytes:]), true
}

// NewStateWithProject mints a state that carries a project key and, optionally,
// a redirect origin in the SAME sealed value. The base is empty when the start
// request named a project but no redirect_base: the project is still checked at
// the callback, but there is no chosen origin to re-validate.
//
// The payload is the same 32 random bytes as the other mints, followed by a
// marker, a one-byte project length, the project and the base. VerifyState
// keeps comparing the whole encoded token byte-for-byte, so changing either
// field leaves a state the service did not issue.
func NewStateWithProject(provider, project, base string) (string, error) {
	if provider == "" {
		return "", fmt.Errorf("oauth state needs a provider, got %q", provider)
	}
	if project == "" {
		return "", fmt.Errorf("oauth state needs a project, got %q", project)
	}
	if len(project) > maxStateProjectBytes {
		return "", fmt.Errorf("oauth state project is %d bytes, want at most %d", len(project), maxStateProjectBytes)
	}

	payload := make([]byte, stateBytes, stateBytes+2+len(project)+len(base))
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		return "", fmt.Errorf("reading random bytes for an oauth state: %w", err)
	}
	payload = append(payload, stateProjectMarker, byte(len(project)))
	payload = append(payload, project...)
	payload = append(payload, base...)

	return provider + StateSeparator + base64.RawURLEncoding.EncodeToString(payload), nil
}

// ProjectBaseFromState reads the project and the redirect origin carried by a
// sealed state.
//
// Three older shapes stay readable so the no-project path is unchanged: a bare
// NewState has neither, and a NewStateWithBase has a base and no project. A
// malformed project-bearing payload returns ok=false rather than guesses at a
// length: the callback refuses it instead of quietly falling back to the global
// allow-list, which would be a different origin from the one the browser was
// sent to.
func ProjectBaseFromState(value string) (project, base string, ok bool) {
	_, token, ok := splitState(value)
	if !ok {
		return "", "", false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", "", false
	}
	if len(decoded) <= stateBytes {
		return "", "", true
	}
	if decoded[stateBytes] != stateProjectMarker {
		return "", string(decoded[stateBytes:]), true
	}
	if len(decoded) < stateBytes+3 {
		return "", "", false
	}
	length := int(decoded[stateBytes+1])
	if length == 0 || len(decoded) < stateBytes+2+length {
		return "", "", false
	}
	return string(decoded[stateBytes+2 : stateBytes+2+length]), string(decoded[stateBytes+2+length:]), true
}

// NewStateWithApplication mints a state carrying the resolved application key,
// its tenant id and the chosen redirect origin in one sealed value.
//
// The callback re-resolves the key through the applications registry and
// refuses if the tenant or the allowed bases have changed since the browser
// started the flow. A state is browser-carried data and never authority on its
// own; VerifyState still compares the whole token byte-for-byte.
func NewStateWithApplication(provider, application string, tenantID id.UUID, base string) (string, error) {
	if provider == "" {
		return "", fmt.Errorf("oauth state needs a provider, got %q", provider)
	}
	if len(application) > maxStateProjectBytes {
		return "", fmt.Errorf("oauth state application is %d bytes, want at most %d", len(application), maxStateProjectBytes)
	}

	payload := make([]byte, stateBytes, stateBytes+2+len(application)+len(tenantID)+len(base))
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		return "", fmt.Errorf("reading random bytes for an oauth state: %w", err)
	}
	payload = append(payload, stateApplicationMarker, byte(len(application)))
	payload = append(payload, application...)
	payload = append(payload, tenantID[:]...)
	payload = append(payload, base...)

	return provider + StateSeparator + base64.RawURLEncoding.EncodeToString(payload), nil
}

// ApplicationStateFromState reads the application key, tenant id and redirect
// origin carried by NewStateWithApplication. Older state shapes return an empty
// key and the zero tenant; a malformed application payload returns ok=false so
// the callback refuses rather than guesses at its fields.
func ApplicationStateFromState(value string) (application string, tenantID id.UUID, base string, ok bool) {
	_, token, ok := splitState(value)
	if !ok {
		return "", id.UUID{}, "", false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", id.UUID{}, "", false
	}
	if len(decoded) <= stateBytes {
		return "", id.UUID{}, "", true
	}
	if decoded[stateBytes] == stateProjectMarker {
		project, legacyBase, valid := projectFromProjectState(decoded)
		return project, id.UUID{}, legacyBase, valid
	}
	if decoded[stateBytes] != stateApplicationMarker {
		return "", id.UUID{}, string(decoded[stateBytes:]), true
	}
	if len(decoded) < stateBytes+3 {
		return "", id.UUID{}, "", false
	}
	length := int(decoded[stateBytes+1])
	start := stateBytes + 2
	end := start + length
	if end+len(tenantID) > len(decoded) {
		return "", id.UUID{}, "", false
	}
	copy(tenantID[:], decoded[end:end+len(tenantID)])
	return string(decoded[start:end]), tenantID, string(decoded[end+len(tenantID):]), true
}

func projectFromProjectState(decoded []byte) (string, string, bool) {
	if len(decoded) < stateBytes+3 {
		return "", "", false
	}
	length := int(decoded[stateBytes+1])
	if length == 0 || len(decoded) < stateBytes+2+length {
		return "", "", false
	}
	return string(decoded[stateBytes+2 : stateBytes+2+length]), string(decoded[stateBytes+2+length:]), true
}

// VerifyState reports whether presented is the state this service put in the
// cookie for provider.
//
// All three arguments are attacker-influenced: provider comes from the URL, and
// the cookie and the query parameter are both under the browser's control in a
// cross-site request. So every rejection is a plain `false` and there is no branch
// that reveals which part failed.
func VerifyState(provider, sealed, presented string) bool {
	sealedProvider, sealedToken, ok := splitState(sealed)
	if !ok {
		return false
	}
	presentedProvider, presentedToken, ok := splitState(presented)
	if !ok {
		return false
	}

	if subtle.ConstantTimeCompare([]byte(sealedProvider), []byte(provider)) != 1 {
		return false
	}
	if sealedProvider != presentedProvider {
		return false
	}

	return subtle.ConstantTimeCompare([]byte(sealedToken), []byte(presentedToken)) == 1
}

func splitState(value string) (provider, token string, ok bool) {
	provider, token, found := strings.Cut(value, StateSeparator)
	if !found || provider == "" || token == "" {
		return "", "", false
	}
	if strings.Contains(token, StateSeparator) {
		return "", "", false
	}
	return provider, token, true
}
