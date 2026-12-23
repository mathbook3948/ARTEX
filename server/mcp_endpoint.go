package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"runtime/debug"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcptools"
)

const maxMCPRequestBytes = 1 << 20

// mcpGrantKey is the TokenInfo.Extra key of the request's *db.OAuthGrant.
const mcpGrantKey = "grant"

// mcpHandler serves the ARTEX MCP tools over streamable HTTP to clients with an
// OAuth access token (oauth.go). A console session is not accepted here, and
// an access token is not accepted by /api. Tools call api with the principal
// of the grant.
func (s *Server) mcpHandler(api http.Handler) http.Handler {
	srv := mcptools.NewServer(mcpAPI{api}, &mcp.Implementation{Name: "artex", Version: BuildVersion})
	srv.AddReceivingMiddleware(withMCPGrant)
	transport := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		JSONResponse:        true,
		MaxRequestBodyBytes: maxMCPRequestBytes,
		// The bearer token already stops DNS rebinding, and the check would
		// refuse a reverse proxy on the same host.
		DisableLocalhostProtection: true,
	})
	return http.NewCrossOriginProtection().Handler(s.withOAuthOrigin(func(w http.ResponseWriter, r *http.Request, origin string) {
		w.Header().Set("Cache-Control", "no-store")
		auth.RequireBearerToken(s.verifyMCPToken(origin+mcpPath), &auth.RequireBearerTokenOptions{
			ResourceMetadataURL: origin + "/.well-known/oauth-protected-resource" + mcpPath,
			Scopes:              []string{oauthScope},
		})(transport).ServeHTTP(w, r)
	}))
}

func (s *Server) verifyMCPToken(resource string) auth.TokenVerifier {
	return func(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		if s.m == nil || s.m.pg == nil {
			return nil, errors.New(errDataSourceUnavailable)
		}
		grant, expires, err := s.m.pg.OAuthGrantByAccessToken(s.hashOAuthSecret(token), resource, s.passwordVersionKey())
		if errors.Is(err, db.ErrOAuthInvalidGrant) {
			return nil, auth.ErrInvalidToken
		}
		if err != nil {
			oauthStoreError(err)
			return nil, errors.New(errDataSourceUnavailable)
		}
		return &auth.TokenInfo{
			Scopes: []string{oauthScope}, Expiration: expires, UserID: grant.ID,
			Extra: map[string]any{mcpGrantKey: grant},
		}, nil
	}
}

type mcpGrantContextKey struct{}

// withMCPGrant moves the grant of the bearer token into the context of the
// tool call.
func withMCPGrant(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if extra := req.GetExtra(); extra != nil && extra.TokenInfo != nil {
			if grant, ok := extra.TokenInfo.Extra[mcpGrantKey].(*db.OAuthGrant); ok {
				ctx = context.WithValue(ctx, mcpGrantContextKey{}, grant)
			}
		}
		return next(ctx, method, req)
	}
}

// mcpAPI runs tool calls on the API routes of this process.
type mcpAPI struct{ handler http.Handler }

func (a mcpAPI) Do(ctx context.Context, method, path string, body any) (text string, err error) {
	// The SDK runs tool calls in goroutines of its own, outside the recovery of
	// net/http, so a panic would end the process.
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[mcp] panic in %s %s: %v\n%s", method, path, p, debug.Stack())
			text, err = "", errors.New("internal error in ARTEX")
		}
	}()
	grant, ok := ctx.Value(mcpGrantContextKey{}).(*db.OAuthGrant)
	if !ok {
		return "", errors.New("the call has no signed-in user")
	}
	payload := []byte{}
	if body != nil {
		if payload, err = json.Marshal(body); err != nil {
			return "", err
		}
	}
	r, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	r.Header.Set("Content-Type", "application/json")
	if method != http.MethodGet {
		log.Printf("[mcp] %q as %q: %s %s", grant.ClientName, grant.Username, method, path)
	}
	w := &responseCapture{header: http.Header{}}
	a.handler.ServeHTTP(w, withPrincipal(r, Principal{
		UserID: grant.UserID, Username: grant.Username, Method: AuthOAuth,
		IssuedAt: grant.CreatedAt, ExpiresAt: grant.ExpiresAt,
	}))
	return mcptools.ReadResponse(w.statusCode(), w.body.Bytes(), config.Redact)
}

// responseCapture keeps the status and at most one byte more than
// mcptools.MaxResponseBytes, which ReadResponse needs to see the cut.
type responseCapture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *responseCapture) Header() http.Header { return c.header }

func (c *responseCapture) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
}

func (c *responseCapture) Write(p []byte) (int, error) {
	c.WriteHeader(http.StatusOK)
	keep := min(len(p), mcptools.MaxResponseBytes+1-c.body.Len())
	c.body.Write(p[:keep])
	return len(p), nil
}

func (c *responseCapture) statusCode() int {
	if c.status == 0 {
		return http.StatusOK
	}
	return c.status
}
