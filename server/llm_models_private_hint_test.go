package server

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// A private address typed as the base URL is refused with a message that names
// the allow-list setting, so a self-hosted model on the LAN can be enabled.
// The message never repeats the address, names that resolve to private
// addresses keep the plain refusal, and addresses the allow-list can never
// open keep it too.
func TestLLMModelsPrivateEndpointHint(t *testing.T) {
	t.Setenv(LLMPublicOnlyEnv, "1") // the strict policy under test
	t.Setenv(LLMPrivateEndpointsEnv, "")
	s := &Server{}

	for _, base := range []string{
		"http://192.168.0.231:8000/v1",
		"http://10.1.2.3:11434/v1",
		"http://127.0.0.1:8000/v1",
		"http://localhost:11434/v1",
		"http://[fd00::5]:8000/v1",
	} {
		resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
			"provider": "openai", "base_url": base, "api_key": "sk-test",
		})
		errMsg, _ := resp["error"].(string)
		if resp["ok"] != false || !strings.Contains(errMsg, "not allowed") || !strings.Contains(errMsg, LLMPrivateEndpointsEnv) {
			t.Errorf("%s: answered %v, want a refusal naming %s", base, resp, LLMPrivateEndpointsEnv)
		}
		for _, leak := range []string{"192.168", "10.1.2.3", "127.0.0.1", "fd00", "8000", "11434"} {
			if strings.Contains(errMsg, leak) {
				t.Errorf("%s: refusal %q repeats %q", base, errMsg, leak)
			}
		}
	}

	// Never opened by the allow-list: the plain message, no hint.
	for _, base := range []string{"http://169.254.169.254/v1", "http://[fe80::1]/v1", "http://240.0.0.1/v1"} {
		resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
			"provider": "openai", "base_url": base, "api_key": "sk-test",
		})
		if errMsg, _ := resp["error"].(string); resp["ok"] != false || errMsg != "endpoint URL host is not allowed" {
			t.Errorf("%s: answered %v, want the plain refusal", base, resp)
		}
	}

	// A name that resolves to a private address: the plain message, so the
	// check does not reveal what the name resolves to.
	rs := &Server{modelLookupIP: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.0.231")}, nil
	}}
	resp := postJSON(t, rs.pgListModels, "/api/llm/models", map[string]any{
		"provider": "openai", "base_url": "http://models.lan:8000/v1", "api_key": "sk-test",
	})
	if errMsg, _ := resp["error"].(string); resp["ok"] != false || errMsg != "endpoint URL host is not allowed" {
		t.Errorf("name resolving to a private address: answered %v, want the plain refusal", resp)
	}

	// The proxy URL gets the same hint.
	resp = postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "openai", "base_url": "https://api.openai.com/v1", "proxy": "http://192.168.0.10:3128", "api_key": "sk-test",
	})
	if errMsg, _ := resp["error"].(string); resp["ok"] != false || !strings.HasPrefix(errMsg, "proxy URL host is not allowed") || !strings.Contains(errMsg, LLMPrivateEndpointsEnv) {
		t.Errorf("private proxy: answered %v, want a proxy refusal naming %s", resp, LLMPrivateEndpointsEnv)
	}
}
