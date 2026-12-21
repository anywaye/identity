package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/anywaye/identity/internal/auth"
	"github.com/anywaye/identity/internal/oauth"
	"github.com/anywaye/identity/internal/users"
)

const (
	socialLoginPrefix = "/v1/auth/oauth"

	OAuthStateCookieName = "__Host-oauth-state"

	OAuthLinkCookieName = "__Host-oauth-link"

	OAuthStateTTL = 10 * time.Minute

	oauthLinkCookieValue = "1"
)

// Social is this surface's dependency: the configured providers, and the use case
// that finishes a round trip.
//
// One interface rather than two because a deployment that can build the redirect but
// not finish it — or the reverse — is a half-mounted flow that fails at the browser
// with a 404 on the callback, and the two halves are constructed together from one
// `oauth.Settings`.
type Social interface {
	Lookup(provider string) (oauth.Provider, error)
	RedirectBase() string
	AllowedRedirectBases() []string
	// ProjectRedirectBases is the allow-list for a project named on the START
	// leg. The false case means the project is unknown; the start route refuses
	// rather than falling back to the global list.
	ProjectRedirectBases(project string) ([]string, bool)
	Callback(ctx context.Context, in auth.SocialCallbackInput) (auth.LoginResult, error)

	// ConfirmSocialLink spends the emailed proof and mints its session. It is on
	// this dependency rather than a fourth surface because the whole flow is the
	// one social contract: the callback sends the proof, the email carries it, and
	// this is the only place it can become a connection.
	ConfirmSocialLink(ctx context.Context, in auth.SocialLinkConfirmInput) (auth.LoginResult, error)
}

// WithSocial mounts the social-login routes.
//
// It is an Option for the reason WithAuth is: the routes are ABSENT when no provider
// is configured, so a deployment with no OAuth client credentials serves a clean 404
// rather than a redirect to a provider it cannot authenticate with. Every other
// optional surface in this service follows the same rule, and the one that does not
// — the recovery surface — says in its own comment why it differs.
func WithSocial(s Social) Option {
	return func(o *options) {
		if s != nil {
			o.social = s
		}
	}
}

func (o options) registerSocialRoutes(r chiRouter) {
	if o.social == nil {
		return
	}
	r.Get(socialLoginPrefix+"/{provider}", o.handleSocialStart)
	r.Get(socialLoginPrefix+"/{provider}/callback", o.handleSocialCallback)
	r.Post("/v1/social-link/confirm", o.sessionCredentialOnly(o.handleSocialLinkConfirm))
}

// handleSocialLinkConfirm is the emailed proof's only redemption. The token is
// the credential: no password, no session and no api key is required, and an api
// key is refused because the act it performs is a person confirming their mail.
func (o options) handleSocialLinkConfirm(w http.ResponseWriter, r *http.Request) {
	var body *tokenRequest
	if !decodeBody(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.Token) == "" {
		writeProblem(w, r, newProblem(http.StatusUnprocessableEntity, CodeValidationFailed).
			withDetail("the request has an invalid field").
			withFieldErrors([]FieldError{{Field: "token", Code: "required"}}))
		return
	}

	result, err := o.social.ConfirmSocialLink(r.Context(), auth.SocialLinkConfirmInput{
		Token:     body.Token,
		UserAgent: r.UserAgent(),
		IP:        remoteIP(r),
	})
	if err != nil {
		o.writeSocialLinkConfirmError(w, r, err)
		return
	}

	o.setSessionCookie(w, result.Token, result.ExpiresAt)
	writeJSON(w, http.StatusOK, sessionResponse{Token: result.Token, ExpiresAt: result.ExpiresAt})
}

func (o options) writeSocialLinkConfirmError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, auth.ErrSocialLinkTokenNotFound):
		problemFor(w, r, http.StatusNotFound, CodeNotFound,
			"no such confirmation link, or it has already been used")
	case errors.Is(err, auth.ErrSocialLinkProofUnavailable):
		problemFor(w, r, http.StatusServiceUnavailable, CodeServiceUnavailable,
			"this deployment cannot confirm an account link right now")
	default:
		unexpected(w, r, o.logger, err)
	}
}

type socialLinkedResponse struct {
	Provider string `json:"linked_provider"`
}

func (o options) handleSocialStart(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "provider")

	provider, err := o.social.Lookup(name)
	if err != nil {
		notFound(w, r)
		return
	}

	var project string
	var projectBases []string
	if requested, present := r.URL.Query()["project"]; present {
		if len(requested) != 1 {
			problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest,
				"project must name exactly one project")
			return
		}
		project = requested[0]
		var known bool
		projectBases, known = o.social.ProjectRedirectBases(project)
		if !known {
			problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest,
				"project is not one this service knows")
			return
		}
	}

	base := o.social.RedirectBase()
	chosenBase := ""
	if requested, present := r.URL.Query()["redirect_base"]; present {
		if len(requested) != 1 {
			problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest,
				"redirect_base must name exactly one origin")
			return
		}
		allowed := o.social.AllowedRedirectBases()
		if project != "" {
			// A named project narrows the list: an origin that is only on the
			// global list is NOT selectable for that project.
			allowed = projectBases
		}
		chosen, ok := resolveRedirectBase(requested[0], allowed)
		if !ok {
			problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest,
				"redirect_base is not an origin this service may redirect to")
			return
		}
		base = chosen
		chosenBase = chosen
	}

	var state string
	switch {
	case project != "":
		state, err = oauth.NewStateWithProject(provider.Name, project, chosenBase)
	case chosenBase != "":
		state, err = oauth.NewStateWithBase(provider.Name, chosenBase)
	default:
		state, err = oauth.NewState(provider.Name)
	}
	if err != nil {
		unexpected(w, r, o.logger, err)
		return
	}

	o.setOAuthStateCookie(w, state, o.linkingAs(r))

	o.oauthRedirect(w, provider.AuthCodeURL(state, provider.RedirectURI(base)))
}

// resolveRedirectBase matches a request's candidate against the configured
// allow-list exactly. A single trailing slash is normalised away; any path,
// query or other decoration is left to fail the comparison rather than being
// stripped into a match, because the provider compares the whole URI.
func resolveRedirectBase(candidate string, allowed []string) (string, bool) {
	normalized := strings.TrimSuffix(candidate, "/")
	if normalized == "" || strings.HasSuffix(normalized, "/") {
		return "", false
	}
	for _, base := range allowed {
		if normalized == base {
			return base, true
		}
	}
	return "", false
}

func (o options) linkingAs(r *http.Request) bool {
	if o.auth == nil {
		return false
	}
	token := o.presentedToken(r)
	if token == "" {
		return false
	}
	user, err := o.auth.Authenticate(r.Context(), token)
	return err == nil && !user.ID.IsZero()
}

func (o options) handleSocialCallback(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "provider")

	provider, err := o.social.Lookup(name)
	if err != nil {
		notFound(w, r)
		return
	}

	sealedState := readCookie(r, OAuthStateCookieName)
	if !oauth.VerifyState(provider.Name, sealedState, r.URL.Query().Get("state")) {
		o.clearOAuthStateCookies(w)
		problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest,
			"this social sign-in did not start in this browser, so it cannot be finished here")
		return
	}

	project, carried, ok := oauth.ProjectBaseFromState(sealedState)
	if !ok {
		o.clearOAuthStateCookies(w)
		problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest,
			"this social sign-in carries a state this service cannot read")
		return
	}

	base := ""
	allowed := o.social.AllowedRedirectBases()
	if project != "" {
		var known bool
		allowed, known = o.social.ProjectRedirectBases(project)
		if !known {
			o.clearOAuthStateCookies(w)
			problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest,
				"the project this sign-in started on is no longer registered")
			return
		}
	}
	if carried != "" {
		chosen, allowedBase := resolveRedirectBase(carried, allowed)
		if !allowedBase {
			o.clearOAuthStateCookies(w)
			problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest,
				"the origin this sign-in started on is no longer allowed")
			return
		}
		base = chosen
	}
	o.clearOAuthStateCookies(w)

	if reason := r.URL.Query().Get("error"); reason != "" {
		problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest,
			"the oauth provider did not return an authorization code")
		return
	}

	owner, ok := o.linkTarget(w, r)
	if !ok {
		return
	}

	result, err := o.social.Callback(r.Context(), auth.SocialCallbackInput{
		Provider:     provider.Name,
		Code:         r.URL.Query().Get("code"),
		RedirectBase: base,
		LinkTo:       owner,
		UserAgent:    r.UserAgent(),
		IP:           remoteIP(r),
	})
	if err != nil {
		o.writeSocialError(w, r, err)
		return
	}

	if !owner.ID.IsZero() {
		writeJSON(w, http.StatusOK, socialLinkedResponse{Provider: provider.Name})
		return
	}

	if result.MFARequired {
		o.writeChallenge(w, r, result)
		return
	}

	if result.Token == "" {
		unexpected(w, r, o.logger, errNoChallengeToken)
		return
	}

	o.setSessionCookie(w, result.Token, result.ExpiresAt)
	writeJSON(w, http.StatusOK, sessionResponse{Token: result.Token, ExpiresAt: result.ExpiresAt})
}

func (o options) linkTarget(w http.ResponseWriter, r *http.Request) (users.User, bool) {
	if readCookie(r, OAuthLinkCookieName) == "" {
		return users.User{}, true
	}
	if o.auth == nil {
		notFound(w, r)
		return users.User{}, false
	}

	user, err := o.auth.Authenticate(r.Context(), o.presentedToken(r))
	if err != nil {
		unauthorized(w, r)
		return users.User{}, false
	}
	return user, true
}

func (o options) writeSocialError(w http.ResponseWriter, r *http.Request, err error) {
	var fieldErr *users.FieldError

	switch {
	case errors.Is(err, oauth.ErrUnknownProvider):
		notFound(w, r)

	case errors.Is(err, oauth.ErrCodeRefused):
		problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest,
			"the oauth provider refused the authorization code")

	case errors.Is(err, oauth.ErrNoEmail):
		problemFor(w, r, http.StatusBadRequest, CodeInvalidRequest,
			"the oauth provider did not return a verified email address this service will accept")

	case errors.Is(err, oauth.ErrAlreadyLinked):
		problemFor(w, r, http.StatusConflict, CodeConflict,
			"that oauth account is already linked to a different user")

	case errors.Is(err, auth.ErrSocialLinkConfirmationSent):
		// No address in the detail: the callback knows it, but a problem document
		// is not the place to repeat a person's email at a client that only needs
		// to tell them to look in their inbox.
		problemFor(w, r, http.StatusConflict, CodeLinkConfirmationSent,
			"check your email for a link to confirm connecting that account. "+
				"No account has been connected yet")

	case errors.Is(err, auth.ErrSocialEmailInUse):
		problemFor(w, r, http.StatusConflict, CodeConflict,
			"an account already exists for the email address that oauth account reports, "+
				"so this sign-in was refused rather than linked. Sign in with that account instead")

	case errors.Is(err, users.ErrEmailTaken):
		problemFor(w, r, http.StatusConflict, CodeConflict,
			"an account already exists for that email address")

	case errors.Is(err, oauth.ErrProviderUnavailable):
		o.logger.Warn("an oauth provider could not be reached", "provider", chi.URLParam(r, "provider"), "error", err)
		problemFor(w, r, http.StatusBadGateway, CodeServiceUnavailable,
			"the oauth provider could not be reached")

	case errors.Is(err, auth.ErrUnauthenticated):
		unauthorized(w, r)

	case errors.As(err, &fieldErr):
		writeProblem(w, r, newProblem(http.StatusUnprocessableEntity, CodeValidationFailed).
			withDetail("the provider reported an address this service will not store").
			withFieldErrors([]FieldError{{Field: fieldErr.Field, Code: fieldErr.Code}}))

	default:
		unexpected(w, r, o.logger, err)
	}
}

func (o options) setOAuthStateCookie(w http.ResponseWriter, state string, linking bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     OAuthStateCookieName,
		Value:    state,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(OAuthStateTTL.Seconds()),
		Expires:  time.Now().Add(OAuthStateTTL),
	})

	if linking {
		http.SetCookie(w, &http.Cookie{
			Name:     OAuthLinkCookieName,
			Value:    oauthLinkCookieValue,
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   int(OAuthStateTTL.Seconds()),
			Expires:  time.Now().Add(OAuthStateTTL),
		})
	}
}

func (o options) clearOAuthStateCookies(w http.ResponseWriter) {
	for _, name := range []string{OAuthStateCookieName, OAuthLinkCookieName} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
			Expires:  time.Unix(0, 0),
		})
	}
}

func readCookie(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func (o options) oauthRedirect(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusFound)
}
