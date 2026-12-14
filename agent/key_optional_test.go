package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestKeyOptional(t *testing.T) {
	for _, tc := range []struct {
		format, base string
		want         bool
	}{
		{"ollama", "", true},
		{"openai", "http://192.168.0.231:8000/v1", true},
		{"openai-responses", "http://vllm.lan:8000/v1", true},
		{"openai", "", false},                          // OpenAI's public API
		{"openai", "https://api.openai.com/v1", false}, // OpenAI's public API, typed out
		{"openai", "https://API.OpenAI.com./v1", false},
		{"anthropic", "http://192.168.0.231:8000", false},
		{"bedrock-gateway", "https://gw.example/bedrock", false},
		{"openai", "not a url", false},
	} {
		if got := KeyOptional(tc.format, tc.base); got != tc.want {
			t.Errorf("KeyOptional(%q, %q) = %v, want %v", tc.format, tc.base, got, tc.want)
		}
	}
}

// A keyless self-hosted OpenAI-compatible profile is usable and sends a
// placeholder bearer, never OPENAI_API_KEY from the environment.
func TestKeylessCompatibleProfileNeverSendsEnvKey(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-real-cloud-key")
	var auth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	t.Cleanup(srv.Close)

	cfg := ConfigFrom("openai", "m", srv.URL+"/v1", "", "")
	cfg.Stream = false
	if !cfg.KeyOptional() {
		t.Fatal("custom OpenAI-compatible endpoint: KeyOptional = false")
	}
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}}); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if got, _ := auth.Load().(string); got != "Bearer "+keylessPlaceholderKey {
		t.Fatalf("Authorization = %q, want the placeholder", got)
	}
}
