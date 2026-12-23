package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcptools"
)

const (
	testVerifier    = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	testChallenge   = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	testRedirectURI = "http://127.0.0.1:4567/callback"
)

type oauthFixture struct {
	t       *testing.T
	s       *Server
	ts      *httptest.Server
	session string
}

func newOAuthFixture(t *testing.T) *oauthFixture {
	t.Helper()
	s, login := sessionTestServer(t)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM oauth_grants; DELETE FROM oauth_codes`) })
	return &oauthFixture{t: t, s: s, ts: ts, session: login()}
}

func (f *oauthFixture) do(method, path, bearer, contentType, body string) (int, http.Header, map[string]any) {
	f.t.Helper()
	req, err := http.NewRequest(method, f.ts.URL+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, resp.Header, out
}

func (f *oauthFixture) register(redirects ...string) (int, map[string]any) {
	f.t.Helper()
	body, _ := json.Marshal(map[string]any{"client_name": "Test client", "redirect_uris": redirects})
	status, _, out := f.do("POST", "/oauth/register", "", "application/json", string(body))
	return status, out
}

func (f *oauthFixture) clientID() string {
	f.t.Helper()
	status, out := f.register("http://127.0.0.1/callback")
	if status != 201 {
		f.t.Fatalf("register: %d %v", status, out)
	}
	return out["client_id"].(string)
}

func (f *oauthFixture) query(clientID string, change map[string]string) string {
	q := url.Values{
		"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {testRedirectURI}, "state": {"st&1"},
		"code_challenge": {testChallenge}, "code_challenge_method": {"S256"}, "resource": {f.ts.URL + "/mcp"},
	}
	for k, v := range change {
		if v == "" {
			q.Del(k)
		} else {
			q.Set(k, v)
		}
	}
	return q.Encode()
}

func (f *oauthFixture) decide(query string, approve bool) (int, url.Values) {
	f.t.Helper()
	body, _ := json.Marshal(map[string]any{"query": query, "approve": approve})
	status, _, out := f.do("POST", "/api/oauth/authorize", f.session, "application/json", string(body))
	to, _ := out["redirect_to"].(string)
	if status != 200 {
		return status, nil
	}
	if !strings.HasPrefix(to, testRedirectURI+"?") {
		f.t.Fatalf("redirect_to = %q", to)
	}
	u, _ := url.Parse(to)
	return status, u.Query()
}

func (f *oauthFixture) code(clientID string) string {
	f.t.Helper()
	_, q := f.decide(f.query(clientID, nil), true)
	if q.Get("code") == "" || q.Get("state") != "st&1" || q.Get("iss") != f.ts.URL {
		f.t.Fatalf("approval redirect: %v", q)
	}
	return q.Get("code")
}

func (f *oauthFixture) token(form url.Values) (int, map[string]any) {
	f.t.Helper()
	status, h, out := f.do("POST", "/oauth/token", "", "application/x-www-form-urlencoded", form.Encode())
	if h.Get("Cache-Control") != "no-store" {
		f.t.Errorf("token answer may be cached: %q", h.Get("Cache-Control"))
	}
	return status, out
}

func exchangeForm(clientID, code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
		"redirect_uri": {testRedirectURI}, "code_verifier": {testVerifier}}
}

func refreshForm(clientID, token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {token}}
}

func (f *oauthFixture) connect() (clientID, access, refresh string) {
	f.t.Helper()
	clientID = f.clientID()
	status, out := f.token(exchangeForm(clientID, f.code(clientID)))
	if status != 200 {
		f.t.Fatalf("exchange: %d %v", status, out)
	}
	return clientID, out["access_token"].(string), out["refresh_token"].(string)
}

const pingBody = `{"jsonrpc":"2.0","id":1,"method":"ping"}`

func (f *oauthFixture) mcpStatus(token string) int {
	f.t.Helper()
	req, _ := http.NewRequest("POST", f.ts.URL+"/mcp", strings.NewReader(pingBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestOAuthDiscovery(t *testing.T) {
	f := newOAuthFixture(t)
	status, h, _ := f.do("POST", "/mcp", "", "application/json", pingBody)
	metadata := f.ts.URL + "/.well-known/oauth-protected-resource/mcp"
	if challenge := h.Get("WWW-Authenticate"); status != 401 || !strings.Contains(challenge, `resource_metadata="`+metadata+`"`) || !strings.Contains(challenge, `scope="artex"`) {
		t.Errorf("unauthenticated call: %d %q", status, challenge)
	}
	_, _, resource := f.do("GET", "/.well-known/oauth-protected-resource/mcp", "", "", "")
	if resource["resource"] != f.ts.URL+"/mcp" || resource["authorization_servers"].([]any)[0] != f.ts.URL {
		t.Errorf("resource metadata: %v", resource)
	}
	_, _, server := f.do("GET", "/.well-known/oauth-authorization-server", "", "", "")
	if server["issuer"] != f.ts.URL || server["authorization_response_iss_parameter_supported"] != true ||
		server["code_challenge_methods_supported"].([]any)[0] != "S256" {
		t.Errorf("server metadata: %v", server)
	}
}

func TestOAuthOrigin(t *testing.T) {
	proxy := netip.MustParsePrefix("192.0.2.1/32")
	cases := []struct {
		name, public, host, proto, want string
		ok                              bool
	}{
		{"localhost", "", "LOCALHOST:8787", "", "http://localhost:8787", true},
		{"IPv6 loopback", "", "[::1]:80", "", "http://[::1]", true},
		{"plain HTTP on the network", "", "192.0.2.10", "", "http://192.0.2.10", false},
		{"look-alike name", "", "localhost.example.com", "", "http://localhost.example.com", false},
		{"HTTPS proxy", "", "artex.example.com:443", "https", "https://artex.example.com", true},
		{"public URL", "https://artex.example.com", "192.0.2.10", "", "https://artex.example.com", true},
	}
	for _, tc := range cases {
		s := &Server{publicURL: tc.public, trustedProxies: []netip.Prefix{proxy}}
		r := httptest.NewRequest("GET", "/mcp", nil)
		r.Host, r.RemoteAddr = tc.host, "192.0.2.1:999"
		if tc.proto != "" {
			r.Header.Set("X-Forwarded-Proto", tc.proto)
		}
		if got, ok := s.oauthOrigin(r); got != tc.want || ok != tc.ok {
			t.Errorf("%s: %q %v, want %q %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(pingBody))
	r.Host = "192.0.2.10"
	(&Server{}).mcpHandler(http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "ARTEX_PUBLIC_URL") {
		t.Errorf("plain HTTP call: %d %s", w.Code, w.Body)
	}
}

// A client that finds no metadata reports only that; one that registers shows
// the user the reason.
func TestOAuthPlainHTTPExplainsRefusal(t *testing.T) {
	h := (&Server{}).handlerFor(newAPIMux())
	call := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r.Host = "192.0.2.10"
		h.ServeHTTP(w, r)
		return w
	}
	for _, path := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server"} {
		if w := call("GET", path); w.Code != 200 {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	for _, path := range []string{"/oauth/register", "/oauth/token", "/oauth/revoke"} {
		if w := call("POST", path); w.Code != 403 || !strings.Contains(w.Body.String(), "ARTEX_PUBLIC_URL") {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if w := call("GET", "/.well-known/openid-configuration"); w.Code != 404 {
		t.Errorf("unknown metadata path: %d", w.Code)
	}
}

func TestParsePublicURL(t *testing.T) {
	for raw, want := range map[string]string{
		"": "", "https://Artex.example.com/": "https://artex.example.com", "https://a.example:8443": "https://a.example:8443", "http://localhost:8787": "http://localhost:8787",
	} {
		if got, err := ParsePublicURL(raw); err != nil || got != want {
			t.Errorf("ParsePublicURL(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"artex.example.com", "http://artex.example.com", "https://a.example/artex", "https://u:p@a.example", "https://a.example?x=1", "ftp://localhost"} {
		if got, err := ParsePublicURL(raw); err == nil {
			t.Errorf("ParsePublicURL(%q) = %q, want an error", raw, got)
		}
	}
}

func TestOAuthRegisterRedirects(t *testing.T) {
	f := newOAuthFixture(t)
	for _, uri := range []string{"http://localhost:1/callback", "http://127.0.0.1/callback/x", "http://[::1]:5/"} {
		if status, out := f.register(uri); status != 201 || out["token_endpoint_auth_method"] != "none" {
			t.Errorf("%s: %d %v", uri, status, out)
		}
	}
	for _, uri := range []string{
		"https://evil.example/cb", "http://evil.example/cb", "http://localhost.evil.example/", "http://localhost@evil.example/",
		"http://u:p@localhost/", "http://localhost/#x", "javascript:alert(1)", "myapp://callback", "", "//localhost/cb",
		"http://localhost/" + strings.Repeat("a", 600),
	} {
		if status, out := f.register(uri); status != 400 || out["error"] != "invalid_redirect_uri" {
			t.Errorf("%q: %d %v", uri, status, out)
		}
	}
	if status, _ := f.register(); status != 400 {
		t.Errorf("no redirect: %d", status)
	}
	status, out := f.register("https://editor.example.com/redirect", "http://127.0.0.1:33418/")
	if uris, _ := out["redirect_uris"].([]any); status != 201 || len(uris) != 1 || uris[0] != "http://127.0.0.1:33418/" {
		t.Errorf("mixed redirects: %d %v, want only the loopback one", status, out)
	}
}

func TestOAuthAuthorizeChecks(t *testing.T) {
	f := newOAuthFixture(t)
	id := f.clientID()
	path := "/api/oauth/authorize?" + f.query(id, nil)
	if status, _, _ := f.do("GET", path, "", "", ""); status != 401 {
		t.Errorf("without a session: %d", status)
	}
	if status, _, out := f.do("GET", path, f.session, "", ""); status != 200 || out["client_name"] != "Test client" || out["redirect_host"] != "127.0.0.1:4567" {
		t.Errorf("info: %d %v", status, out)
	}
	for name, change := range map[string]map[string]string{
		"unknown client":  {"client_id": "nope"},
		"session token":   {"client_id": f.session},
		"other path":      {"redirect_uri": "http://127.0.0.1:4567/other"},
		"other host":      {"redirect_uri": "http://localhost:4567/callback"},
		"remote redirect": {"redirect_uri": "https://evil.example/callback"},
	} {
		if status, _ := f.decide(f.query(id, change), true); status != 400 {
			t.Errorf("%s: %d, want 400 and no redirect", name, status)
		}
	}
	if status, _ := f.decide(f.query(id, nil)+"&redirect_uri=http://127.0.0.1/callback", true); status != 400 {
		t.Errorf("repeated parameter: %d", status)
	}
	for want, change := range map[string]map[string]string{
		"unsupported_response_type": {"response_type": "token"},
		"invalid_request":           {"code_challenge_method": "plain"},
		"invalid_target":            {"resource": "https://other.example/mcp"},
		"invalid_scope":             {"scope": "admin"},
	} {
		if _, q := f.decide(f.query(id, change), true); q.Get("error") != want || q.Get("code") != "" || q.Get("iss") != f.ts.URL {
			t.Errorf("%v: %v, want %s", change, q, want)
		}
	}
	if _, q := f.decide(f.query(id, map[string]string{"code_challenge": ""}), true); q.Get("error") != "invalid_request" {
		t.Errorf("no PKCE: %v", q)
	}
	if _, q := f.decide(f.query(id, nil), false); q.Get("error") != "access_denied" || q.Get("code") != "" {
		t.Errorf("denied: %v", q)
	}
	if _, q := f.decide(f.query(id, map[string]string{"scope": "artex offline_access"}), true); q.Get("code") == "" {
		t.Errorf("extra scope: %v", q)
	}
}

func TestOAuthCodeExchange(t *testing.T) {
	f := newOAuthFixture(t)
	id := f.clientID()
	code := f.code(id)
	for name, change := range map[string][2]string{
		"wrong verifier": {"code_verifier", strings.Repeat("x", 43)},
		"other redirect": {"redirect_uri", "http://127.0.0.1:1/callback"},
		"other client": {"client_id", func() string {
			_, out := f.register("http://localhost/callback")
			return out["client_id"].(string)
		}()},
	} {
		form := exchangeForm(id, code)
		form.Set(change[0], change[1])
		if status, out := f.token(form); status != 400 || out["error"] != "invalid_grant" {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	if status, out := f.token(exchangeForm("nope", code)); status != 401 || out["error"] != "invalid_client" {
		t.Errorf("unknown client: %d %v", status, out)
	}
	status, out := f.token(exchangeForm(id, code))
	if status != 200 {
		t.Fatalf("exchange: %d %v", status, out)
	}
	access := out["access_token"].(string)
	if got := f.mcpStatus(access); got != 200 {
		t.Fatalf("mcp call: %d", got)
	}
	if status, _ := f.token(exchangeForm(id, code)); status != 400 {
		t.Errorf("second exchange: %d", status)
	}
	if got := f.mcpStatus(access); got != 401 {
		t.Errorf("mcp call after a replayed code: %d, want 401", got)
	}
	expired := f.code(id)
	if _, err := f.s.m.pg.Exec(`UPDATE oauth_codes SET expires_at=now() WHERE code_hash=$1`, f.s.hashOAuthSecret(expired)); err != nil {
		t.Fatal(err)
	}
	if status, _ := f.token(exchangeForm(id, expired)); status != 400 {
		t.Errorf("expired code: %d", status)
	}
}

func TestOAuthRefreshRotation(t *testing.T) {
	f := newOAuthFixture(t)
	id, access, refresh := f.connect()
	status, out := f.token(refreshForm(id, refresh))
	if status != 200 || out["refresh_token"] == refresh || out["access_token"] == access {
		t.Fatalf("refresh: %d %v", status, out)
	}
	renewed := out["access_token"].(string)
	if got := f.mcpStatus(renewed); got != 200 {
		t.Errorf("renewed token: %d", got)
	}
	if status, _ := f.token(refreshForm(id, refresh)); status != 200 {
		t.Errorf("same refresh token at the same moment: %d, want 200", status)
	}
	if status, _ := f.token(refreshForm(id, access)); status != 400 {
		t.Errorf("access token used as refresh token: %d", status)
	}
	if got := f.mcpStatus(out["refresh_token"].(string)); got != 401 {
		t.Errorf("refresh token used as access token: %d", got)
	}
	if _, err := f.s.m.pg.Exec(`UPDATE oauth_tokens SET used_at=now() - interval '1 minute' WHERE used_at IS NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if status, _ := f.token(refreshForm(id, refresh)); status != 400 {
		t.Errorf("replayed refresh token: %d", status)
	}
	if got := f.mcpStatus(renewed); got != 401 {
		t.Errorf("after a replay: %d, want 401", got)
	}
}

func TestOAuthTokenSeparateFromSession(t *testing.T) {
	f := newOAuthFixture(t)
	_, access, _ := f.connect()
	if status, _, _ := f.do("GET", "/api/tasks", access, "", ""); status != 401 {
		t.Errorf("OAuth token on /api: %d, want 401", status)
	}
	if got := f.mcpStatus(f.session); got != 401 {
		t.Errorf("console session on /mcp: %d, want 401", got)
	}
	f.s.publicURL = "https://artex.example.com"
	if got := f.mcpStatus(access); got != 401 {
		t.Errorf("token for another resource: %d, want 401", got)
	}
}

func TestOAuthGrantEnds(t *testing.T) {
	user := func(f *oauthFixture) *db.User { return artexUser(f.t, f.s) }
	cases := map[string]func(f *oauthFixture, id, access, refresh string){
		"expired access token": func(f *oauthFixture, _, _, _ string) {
			if _, err := f.s.m.pg.Exec(`UPDATE oauth_tokens SET expires_at=now(); UPDATE oauth_grants SET expires_at=now()`); err != nil {
				f.t.Fatal(err)
			}
		},
		"client revokes": func(f *oauthFixture, id, _, refresh string) {
			if status, _, _ := f.do("POST", "/oauth/revoke", "", "application/x-www-form-urlencoded", url.Values{"client_id": {id}, "token": {refresh}}.Encode()); status != 200 {
				f.t.Errorf("revoke: %d", status)
			}
		},
		"disconnected in the console": func(f *oauthFixture, _, _, _ string) {
			_, _, out := f.do("GET", "/api/oauth/grants", f.session, "", "")
			grants := out["grants"].([]any)
			if len(grants) != 1 || out["url"] != f.ts.URL+"/mcp" {
				f.t.Fatalf("grants: %v", out)
			}
			path := "/api/oauth/grants/" + grants[0].(map[string]any)["id"].(string)
			if status, _, _ := f.do("DELETE", path, f.session, "", ""); status != 204 {
				f.t.Errorf("disconnect: %d", status)
			}
			if status, _, _ := f.do("DELETE", path, f.session, "", ""); status != 404 {
				f.t.Errorf("disconnect twice: %d", status)
			}
		},
		"password changed": func(f *oauthFixture, _, _, _ string) {
			if _, err := f.s.m.pg.RotatePassword(user(f).ID, "hash", f.s.passwordVersionKey()); err != nil {
				f.t.Fatal(err)
			}
		},
		"user disabled": func(f *oauthFixture, _, _, _ string) {
			id := user(f).ID
			if _, err := f.s.m.pg.Exec(`UPDATE users SET disabled_at=now() WHERE id=$1`, id); err != nil {
				f.t.Fatal(err)
			}
			f.t.Cleanup(func() { _, _ = f.s.m.pg.Exec(`UPDATE users SET disabled_at=NULL WHERE id=$1`, id) })
		},
	}
	for name, end := range cases {
		t.Run(name, func(t *testing.T) {
			f := newOAuthFixture(t)
			id, access, refresh := f.connect()
			end(f, id, access, refresh)
			if got := f.mcpStatus(access); got != 401 {
				t.Errorf("access token: %d, want 401", got)
			}
			if status, out := f.token(refreshForm(id, refresh)); status != 400 || out["error"] != "invalid_grant" {
				t.Errorf("refresh token: %d %v", status, out)
			}
			grants, err := f.s.m.pg.ListOAuthGrants(user(f).ID, f.s.passwordVersionKey())
			if err != nil || len(grants) != 0 {
				t.Errorf("listed grants: %v, %v", grants, err)
			}
		})
	}
}

func TestOAuthSigningKeyEndsTokens(t *testing.T) {
	f := newOAuthFixture(t)
	id, access, refresh := f.connect()
	f.s.jwtKey = []byte("another synthetic signing key")
	if got := f.mcpStatus(access); got != 401 {
		t.Errorf("access token: %d, want 401", got)
	}
	if status, out := f.token(refreshForm(id, refresh)); status != 401 || out["error"] != "invalid_client" {
		t.Errorf("refresh token: %d %v", status, out)
	}
	if status, out := f.token(refreshForm(f.clientID(), refresh)); status != 400 || out["error"] != "invalid_grant" {
		t.Errorf("refresh token, new client_id: %d %v", status, out)
	}
}

func TestOAuthApprovalNeedsActiveSession(t *testing.T) {
	f := newOAuthFixture(t)
	id := f.clientID()
	code := f.code(id)
	if _, err := f.s.m.pg.RotatePassword(artexUser(t, f.s).ID, "hash", f.s.passwordVersionKey()); err != nil {
		t.Fatal(err)
	}
	// The process still trusts the session it checked a moment ago.
	if status, _ := f.decide(f.query(id, nil), true); status != 401 {
		t.Errorf("approval with a revoked session: %d, want 401", status)
	}
	if status, _ := f.token(exchangeForm(id, code)); status != 400 {
		t.Errorf("code approved before the password change: %d, want 400", status)
	}
}

type bearerTransport string

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

func callMCPTool(t *testing.T, client *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res.Content[0].(*mcp.TextContent).Text, res.IsError
}

func TestMCPToolsOverHTTP(t *testing.T) {
	f := newOAuthFixture(t)
	_, access, _ := f.connect()
	fid, err := f.s.m.pg.AddFinding(0, 0, "mcp-test", "mcp finding", "high", "summary", "the proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.s.m.pg.DeleteFinding(fid) })
	id := strconv.FormatInt(fid, 10)
	client, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(),
		&mcp.StreamableClientTransport{Endpoint: f.ts.URL + "/mcp", HTTPClient: &http.Client{Transport: bearerTransport(access)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if text, _ := callMCPTool(t, client, "artex_health", nil); !strings.Contains(text, `"service":"artex"`) {
		t.Errorf("health: %s", text)
	}
	if text, _ := callMCPTool(t, client, "artex_get_finding", map[string]any{"finding_id": id}); !strings.Contains(text, "the proof") {
		t.Errorf("finding: %s", text)
	}
	for _, status := range mcptools.FindingStatuses {
		if text, isErr := callMCPTool(t, client, "artex_update_finding_status", map[string]any{"finding_id": id, "status": status}); isErr || !strings.Contains(text, `"status":"`+status+`"`) {
			t.Errorf("status %s: %s", status, text)
		}
	}
	for _, tool := range []string{"artex_get_finding_traffic", "artex_list_finding_retests"} {
		if text, isErr := callMCPTool(t, client, tool, map[string]any{"finding_id": id}); isErr {
			t.Errorf("%s: %s", tool, text)
		}
	}
	if text, isErr := callMCPTool(t, client, "artex_get_finding", map[string]any{"finding_id": "999999999"}); !isErr || !strings.Contains(text, "404") {
		t.Errorf("missing finding: %v %s", isErr, text)
	}
}

func TestMCPAPINeedsGrantAndCapsResponse(t *testing.T) {
	big := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := requestPrincipal(r); !ok || p.Username != "ARTEX" || p.Method != AuthOAuth {
			t.Errorf("principal: %+v", p)
		}
		for range 100 {
			_, _ = w.Write([]byte(strings.Repeat("a", 10_000)))
		}
	})
	if _, err := (mcpAPI{big}).Do(t.Context(), "GET", "/api/tasks", nil); err == nil {
		t.Error("call without a grant succeeded")
	}
	ctx := context.WithValue(t.Context(), mcpGrantContextKey{}, &db.OAuthGrant{Username: "ARTEX", ExpiresAt: time.Now()})
	text, err := (mcpAPI{big}).Do(ctx, "GET", "/api/tasks", nil)
	if err != nil || len(text) > mcptools.MaxResponseBytes+100 || !strings.HasSuffix(text, "[response truncated at 512 KiB]") {
		t.Errorf("len %d, %v", len(text), err)
	}
}

func TestMCPRefusesCrossOriginPages(t *testing.T) {
	s := &Server{}
	r := httptest.NewRequest("POST", "http://localhost/mcp", strings.NewReader(pingBody))
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	s.mcpHandler(http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != 403 {
		t.Errorf("status %d, want 403", w.Code)
	}
}

func TestMCPAPISurvivesPanic(t *testing.T) {
	api := mcpAPI{http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("synthetic") })}
	ctx := context.WithValue(t.Context(), mcpGrantContextKey{}, &db.OAuthGrant{})
	if text, err := api.Do(ctx, "GET", "/api/health", nil); err == nil || text != "" || strings.Contains(err.Error(), "synthetic") {
		t.Errorf("Do = %q, %v", text, err)
	}
}
