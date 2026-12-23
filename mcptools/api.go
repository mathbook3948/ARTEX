// Package mcptools defines the ARTEX MCP tools once for both servers: the
// stdio program (cmd/artex-mcp-server) and the /mcp endpoint of the ARTEX
// server. Every tool is one call to the ARTEX HTTP API.
package mcptools

import (
	"context"
	"fmt"
	"strings"
)

// MaxResponseBytes caps the API response text a tool returns.
const MaxResponseBytes = 512 << 10

const maxErrorBytes = 512

// API performs one ARTEX API call and returns the text ReadResponse makes of
// the answer. A non-nil body is sent as JSON.
type API interface {
	Do(ctx context.Context, method, path string, body any) (string, error)
}

// ReadResponse turns an API answer into tool output. raw may be longer than
// MaxResponseBytes: the text is cut there and says so. redact masks secrets in
// the message of a failed call.
func ReadResponse(status int, raw []byte, redact func(string) string) (string, error) {
	truncated := len(raw) > MaxResponseBytes
	if truncated {
		raw = raw[:MaxResponseBytes]
	}
	if status >= 300 && status < 400 {
		return "", fmt.Errorf("ARTEX server returned redirect HTTP %d (redirects are refused to protect credentials)", status)
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("ARTEX API HTTP %d: %s", status, cut(strings.TrimSpace(redact(string(raw))), maxErrorBytes))
	}
	text := strings.ToValidUTF8(string(raw), "")
	if truncated {
		text += "\n[response truncated at 512 KiB]"
	}
	return text, nil
}

func cut(s string, max int) string {
	if len(s) > max {
		s = s[:max] + "..."
	}
	return strings.ToValidUTF8(s, "")
}
