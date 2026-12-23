package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// OAuth 2.1 authorization server for the /mcp endpoint: metadata (RFC 8414),
// dynamic client registration (RFC 7591), authorization code with PKCE,
// rotating refresh tokens and revocation (RFC 7009). The user signs in and
// approves on the console page /oauth/authorize, which calls
// /api/oauth/authorize with the console session.

const (
	mcpPath    = "/mcp"
	oauthScope = "artex"

	oauthCodeTTL    = 2 * time.Minute
	oauthAccessTTL  = time.Hour
	oauthRefreshTTL = 30 * 24 * time.Hour

	oauthClientAudience     = "artex-oauth-client"
	oauthMaxRedirectURIs    = 10
	oauthMaxRedirectURILen  = 512
	oauthMaxClientNameBytes = 100
)

const errInsecureOAuth = "MCP sign-in needs HTTPS, or a localhost address. Behind an HTTPS reverse proxy, set ARTEX_PUBLIC_URL to the https:// address of the console"

// ParsePublicURL parses ARTEX_PUBLIC_URL, the address clients reach ARTEX at.
// Empty means it is taken from each request.
func ParsePublicURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("not a valid URL")
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", errors.New("must be only a scheme and host, like https://artex.example.com")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopbackHost(u.Hostname())) {
		return "", errors.New("must be https:// (http:// is accepted for localhost only)")
	}
	return canonicalOrigin(u)
}

// WithPublicURL sets the origin ParsePublicURL returned.
func WithPublicURL(origin string) Option {
	return func(s *Server) { s.publicURL = origin }
}

// oauthOrigin is the OAuth issuer for r. ok is false when r arrived over plain
// HTTP from a name that is not loopback: tokens would cross the network in
// clear text, and the MCP specification forbids it.
func (s *Server) oauthOrigin(r *http.Request) (origin string, ok bool) {
	if s.publicURL != "" {
		return s.publicURL, true
	}
	u := &url.URL{Scheme: "http", Host: r.Host}
	if s.isHTTPS(r) {
		u.Scheme = "https"
	}
	origin, err := canonicalOrigin(u)
	return origin, err == nil && (u.Scheme == "https" || isLoopbackHost(u.Hostname()))
}

type oauthOriginHandler func(w http.ResponseWriter, r *http.Request, origin string)

func (s *Server) withOAuthOrigin(h oauthOriginHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin, ok := s.oauthOrigin(r)
		if !ok {
			writeOAuthErr(w, http.StatusForbidden, "invalid_request", errInsecureOAuth)
			return
		}
		h(w, r, origin)
	}
}

func (s *Server) registerOAuthAPI(mux *apiMux) {
	s.handle(mux, "GET /api/oauth/authorize", perm.Authenticated, s.oauthAuthorizeInfo)
	s.handle(mux, "POST /api/oauth/authorize", perm.Authenticated, s.oauthAuthorizeDecide)
	s.handle(mux, "GET /api/oauth/grants", perm.Authenticated, s.oauthListGrants)
	s.handle(mux, "DELETE /api/oauth/grants/{id}", perm.Authenticated, s.oauthRevokeGrant)
}

// withMetadataOrigin serves metadata at an insecure address too: a client that
// finds it goes on to register, and shows the user why that is refused.
func (s *Server) withMetadataOrigin(h oauthOriginHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin, _ := s.oauthOrigin(r)
		if origin == "" {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "the Host header is not valid")
			return
		}
		h(w, r, origin)
	}
}

func oauthServerMetadata(w http.ResponseWriter, _ *http.Request, origin string) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         origin,
		"authorization_endpoint":                         origin + "/oauth/authorize",
		"token_endpoint":                                 origin + "/oauth/token",
		"registration_endpoint":                          origin + "/oauth/register",
		"revocation_endpoint":                            origin + "/oauth/revoke",
		"scopes_supported":                               []string{oauthScope},
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"code_challenge_methods_supported":               []string{"S256"},
		"authorization_response_iss_parameter_supported": true,
	})
}

func oauthResourceMetadata(w http.ResponseWriter, _ *http.Request, origin string) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 origin + mcpPath,
		"resource_name":            "ARTEX",
		"authorization_servers":    []string{origin},
		"scopes_supported":         []string{oauthScope},
		"bearer_methods_supported": []string{"header"},
	})
}

func writeOAuthErr(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{"error": code, "error_description": description})
}

// oauthClient is a registered client. Its client_id is these claims, signed:
// registration needs no sign-in, so it stores nothing.
type oauthClient struct {
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
	jwt.RegisteredClaims
}

// oauthKey derives the key for one purpose from the session signing key.
func (s *Server) oauthKey(purpose string) []byte {
	mac := hmac.New(sha256.New, s.jwtKey)
	mac.Write([]byte(purpose))
	return mac.Sum(nil)
}

func (s *Server) oauthClientKey() []byte { return s.oauthKey("artex oauth client v1") }

func (s *Server) signOAuthClient(name string, redirectURIs []string, now time.Time) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, oauthClient{
		Name:         name,
		RedirectURIs: redirectURIs,
		RegisteredClaims: jwt.RegisteredClaims{
			Audience: jwt.ClaimStrings{oauthClientAudience},
			IssuedAt: jwt.NewNumericDate(now),
		},
	}).SignedString(s.oauthClientKey())
}

func (s *Server) parseOAuthClient(id string) (*oauthClient, bool) {
	c := &oauthClient{}
	_, err := jwt.ParseWithClaims(id, c, func(*jwt.Token) (any, error) { return s.oauthClientKey(), nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithAudience(oauthClientAudience))
	return c, err == nil
}

// parseLoopbackRedirect accepts http://localhost, 127.0.0.0/8 or [::1] with any
// port and path. Anyone may register a client, so a code is only ever sent to
// the computer of the person who approved it.
func parseLoopbackRedirect(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > oauthMaxRedirectURILen || u.Scheme != "http" || u.User != nil ||
		strings.Contains(raw, "#") || !isLoopbackHost(u.Hostname()) {
		return nil, false
	}
	return u, true
}

// allowsRedirect compares everything but the port, which a native client picks
// anew for each sign-in (RFC 8252 section 7.3).
func (c *oauthClient) allowsRedirect(u *url.URL) bool {
	return slices.ContainsFunc(c.RedirectURIs, func(raw string) bool {
		reg, ok := parseLoopbackRedirect(raw)
		return ok && strings.EqualFold(reg.Hostname(), u.Hostname()) &&
			reg.EscapedPath() == u.EscapedPath() && reg.RawQuery == u.RawQuery
	})
}

func (s *Server) oauthRegister(w http.ResponseWriter, r *http.Request, _ string) {
	var req struct {
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if err := decode(w, r, &req); err != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_client_metadata", "the body must be a JSON object")
		return
	}
	// Some clients also register an https page of their vendor. They still work
	// without it, on their loopback address.
	redirectURIs := slices.DeleteFunc(req.RedirectURIs, func(raw string) bool {
		_, ok := parseLoopbackRedirect(raw)
		return !ok
	})
	if len(redirectURIs) == 0 || len(redirectURIs) > oauthMaxRedirectURIs {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_redirect_uri", fmt.Sprintf("redirect_uris needs 1 to %d http:// addresses on localhost, 127.0.0.1 or [::1]", oauthMaxRedirectURIs))
		return
	}
	name := strings.TrimSpace(plainLine(req.ClientName, oauthMaxClientNameBytes))
	if name == "" {
		name = "MCP client"
	}
	now := time.Now()
	id, err := s.signOAuthClient(name, redirectURIs, now)
	if err != nil {
		writeOAuthErr(w, http.StatusInternalServerError, "server_error", "could not register the client")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  id,
		"client_id_issued_at":        now.Unix(),
		"client_name":                name,
		"redirect_uris":              redirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
		"scope":                      oauthScope,
	})
}

// oauthAuthorization is a checked authorization request.
type oauthAuthorization struct {
	client      *oauthClient
	clientID    string
	redirectURI string
	redirect    *url.URL
	state       string
	challenge   string
	issuer      string
}

// redirectTo builds the address the browser returns to.
func (a *oauthAuthorization) redirectTo(params url.Values) string {
	if a.state != "" {
		params.Set("state", a.state)
	}
	params.Set("iss", a.issuer)
	u := *a.redirect
	if u.RawQuery != "" {
		u.RawQuery += "&"
	}
	u.RawQuery += params.Encode()
	return u.String()
}

func (a *oauthAuthorization) deny(code, description string) string {
	return a.redirectTo(url.Values{"error": {code}, "error_description": {description}})
}

// parseOAuthAuthorization checks the query of an authorization request.
// problem is set when the client or its redirect address is not valid, so the
// browser must not be sent there. rejected is the redirect that reports any
// other error to the client.
func (s *Server) parseOAuthAuthorization(rawQuery, issuer string) (a *oauthAuthorization, rejected, problem string) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, "", "The sign-in link is not valid"
	}
	for _, values := range q {
		if len(values) > 1 {
			return nil, "", "The sign-in link repeats a parameter"
		}
	}
	client, ok := s.parseOAuthClient(q.Get("client_id"))
	if !ok {
		return nil, "", "This MCP client is not registered here. Remove its saved sign-in and connect again"
	}
	redirect, ok := parseLoopbackRedirect(q.Get("redirect_uri"))
	if !ok || !client.allowsRedirect(redirect) {
		return nil, "", "The return address does not match the one this MCP client registered"
	}
	a = &oauthAuthorization{
		client: client, clientID: q.Get("client_id"), redirectURI: q.Get("redirect_uri"), redirect: redirect,
		state: q.Get("state"), challenge: q.Get("code_challenge"), issuer: issuer,
	}
	switch scopes := strings.Fields(q.Get("scope")); {
	case q.Get("response_type") != "code":
		return a, a.deny("unsupported_response_type", "response_type must be code"), ""
	case q.Get("code_challenge_method") != "S256" || !validPKCEValue(a.challenge) || len(a.challenge) != 43:
		return a, a.deny("invalid_request", "PKCE with code_challenge_method S256 is required"), ""
	case q.Has("resource") && !sameResource(q.Get("resource"), issuer+mcpPath):
		return a, a.deny("invalid_target", "resource must be "+issuer+mcpPath), ""
	case len(scopes) > 0 && !slices.Contains(scopes, oauthScope):
		return a, a.deny("invalid_scope", "the only scope is "+oauthScope), ""
	}
	return a, "", ""
}

func sameResource(got, want string) bool { return strings.TrimSuffix(got, "/") == want }

// validPKCEValue reports whether v has the length and characters RFC 7636
// allows for a verifier, which a challenge also satisfies.
func validPKCEValue(v string) bool {
	return len(v) >= 43 && len(v) <= 128 && strings.IndexFunc(v, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", c))
	}) < 0
}

// authorization checks the request and answers it unless it can be approved.
func (s *Server) authorization(w http.ResponseWriter, r *http.Request, rawQuery string) (*oauthAuthorization, bool) {
	w.Header().Set("Cache-Control", "no-store")
	origin, ok := s.oauthOrigin(r)
	if !ok {
		writeErr(w, 400, errInsecureOAuth)
		return nil, false
	}
	a, rejected, problem := s.parseOAuthAuthorization(rawQuery, origin)
	if problem != "" {
		writeErr(w, 400, problem)
		return nil, false
	}
	if rejected != "" {
		writeJSON(w, 200, map[string]any{"redirect_to": rejected})
		return nil, false
	}
	return a, true
}

// GET /api/oauth/authorize — what the approval page shows for the
// authorization request in the query, or {redirect_to} when the request must
// go back to the client with an error.
func (s *Server) oauthAuthorizeInfo(w http.ResponseWriter, r *http.Request) {
	a, ok := s.authorization(w, r, r.URL.RawQuery)
	if !ok {
		return
	}
	p, _ := requestPrincipal(r)
	writeJSON(w, 200, map[string]any{
		"client_name":   a.client.Name,
		"redirect_host": a.redirect.Host,
		"username":      p.Username,
	})
}

// POST /api/oauth/authorize — records the user's decision on the authorization
// request in query and returns where the browser goes next.
func (s *Server) oauthAuthorizeDecide(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Query   string `json:"query"`
		Approve bool   `json:"approve"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	a, ok := s.authorization(w, r, req.Query)
	if !ok {
		return
	}
	if !req.Approve {
		writeJSON(w, 200, map[string]any{"redirect_to": a.deny("access_denied", "the user denied the request")})
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, _ := requestPrincipal(r)
	code, hash := s.newOAuthSecret()
	err := pg.CreateOAuthCode(hash, db.OAuthCode{
		ClientID: a.clientID, ClientName: a.client.Name, RedirectURI: a.redirectURI,
		CodeChallenge: a.challenge, Resource: a.issuer + mcpPath,
	}, p.SessionID, s.passwordVersionKey(), oauthCodeTTL)
	if errors.Is(err, db.ErrOAuthInvalidGrant) {
		writeErr(w, 401, "Sign in again to connect an MCP client")
		return
	}
	if err != nil {
		oauthStoreError(err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	log.Printf("[oauth] %q approved MCP client %q", p.Username, a.client.Name)
	writeJSON(w, 200, map[string]any{"redirect_to": a.redirectTo(url.Values{"code": {code}})})
}

// newOAuthSecret returns a random 256-bit code or token and the hash stored
// for it.
func (s *Server) newOAuthSecret() (secret string, hash []byte) {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	secret = base64.RawURLEncoding.EncodeToString(buf)
	return secret, s.hashOAuthSecret(secret)
}

// hashOAuthSecret is keyed, so replacing jwt.key ends every token even when the
// database is not touched (scripts/rotate-secrets.sh --files-only).
func (s *Server) hashOAuthSecret(secret string) []byte {
	mac := hmac.New(sha256.New, s.oauthKey("artex oauth token v1"))
	mac.Write([]byte(secret))
	return mac.Sum(nil)
}

func oauthStoreError(err error) { log.Printf("[oauth] store: %v", err) }

// oauthForm parses the form of a token or revocation request and checks its
// client_id.
func (s *Server) oauthForm(w http.ResponseWriter, r *http.Request) (form url.Values, store *db.DB, ok bool) {
	if err := r.ParseForm(); err != nil {
		writeOAuthErr(w, 400, "invalid_request", "the body must be form-encoded")
		return nil, nil, false
	}
	if _, ok := s.parseOAuthClient(r.PostForm.Get("client_id")); !ok {
		writeOAuthErr(w, 401, "invalid_client", "unknown client_id")
		return nil, nil, false
	}
	if s.m == nil || s.m.pg == nil {
		writeOAuthErr(w, 503, "temporarily_unavailable", errDataSourceUnavailable)
		return nil, nil, false
	}
	return r.PostForm, s.m.pg, true
}

func (s *Server) oauthToken(w http.ResponseWriter, r *http.Request, origin string) {
	form, store, ok := s.oauthForm(w, r)
	if !ok {
		return
	}
	if form.Has("resource") && !sameResource(form.Get("resource"), origin+mcpPath) {
		writeOAuthErr(w, 400, "invalid_target", "resource must be "+origin+mcpPath)
		return
	}
	access, accessHash := s.newOAuthSecret()
	refresh, refreshHash := s.newOAuthSecret()
	pair := db.OAuthTokenPair{Access: accessHash, Refresh: refreshHash, AccessTTL: oauthAccessTTL, RefreshTTL: oauthRefreshTTL}
	var err error
	switch form.Get("grant_type") {
	case "authorization_code":
		verifier := form.Get("code_verifier")
		grantID, _ := s.newOAuthSecret()
		err = store.ExchangeOAuthCode(s.hashOAuthSecret(form.Get("code")), func(c db.OAuthCode) bool {
			sum := sha256.Sum256([]byte(verifier))
			challenge := base64.RawURLEncoding.EncodeToString(sum[:])
			return c.ClientID == form.Get("client_id") && c.RedirectURI == form.Get("redirect_uri") &&
				c.Resource == origin+mcpPath && validPKCEValue(verifier) &&
				subtle.ConstantTimeCompare([]byte(challenge), []byte(c.CodeChallenge)) == 1
		}, grantID, pair, s.passwordVersionKey())
	case "refresh_token":
		err = store.RefreshOAuthToken(s.hashOAuthSecret(form.Get("refresh_token")), form.Get("client_id"), origin+mcpPath, pair, s.passwordVersionKey())
	default:
		writeOAuthErr(w, 400, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
		return
	}
	if errors.Is(err, db.ErrOAuthInvalidGrant) {
		writeOAuthErr(w, 400, "invalid_grant", "the code or refresh token is not valid; sign in again")
		return
	}
	if err != nil {
		oauthStoreError(err)
		writeOAuthErr(w, 503, "temporarily_unavailable", errDataSourceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(oauthAccessTTL / time.Second),
		"refresh_token": refresh,
		"scope":         oauthScope,
	})
}

func (s *Server) oauthRevoke(w http.ResponseWriter, r *http.Request, _ string) {
	form, store, ok := s.oauthForm(w, r)
	if !ok {
		return
	}
	// RFC 7009: an unknown token is answered like a revoked one.
	if _, err := store.RevokeOAuthToken(s.hashOAuthSecret(form.Get("token")), form.Get("client_id")); err != nil {
		oauthStoreError(err)
		writeOAuthErr(w, 503, "temporarily_unavailable", errDataSourceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// GET /api/oauth/grants — the MCP address and the user's connected clients.
// url is empty when sign-in cannot work at the address the console is open at
// (oauthOrigin).
func (s *Server) oauthListGrants(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, _ := requestPrincipal(r)
	grants, err := pg.ListOAuthGrants(p.UserID, s.passwordVersionKey())
	if err != nil {
		oauthStoreError(err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	out := map[string]any{"grants": grants, "url": ""}
	if origin, ok := s.oauthOrigin(r); ok {
		out["url"] = origin + mcpPath
	}
	writeJSON(w, 200, out)
}

func (s *Server) oauthRevokeGrant(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, _ := requestPrincipal(r)
	ok, err := pg.RevokeOAuthGrant(r.PathValue("id"), p.UserID)
	if err != nil {
		oauthStoreError(err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok {
		writeErr(w, 404, "connection not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
