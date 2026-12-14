package server

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A self-hosted OpenAI-compatible server started without a key: the model
// list and the connection test go through with no key, and the model list
// sends no Authorization header at all. OpenAI's public API still asks for one.
func TestKeylessOpenAICompatibleEndpoint(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-real-cloud-key")
	var hits atomic.Int32
	var auth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		auth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" {
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"qwen","object":"model"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"x","object":"chat.completion","model":"qwen","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	t.Cleanup(srv.Close)
	s := &Server{allowLoopbackModels: true} // the fake endpoint listens on loopback (test-only guard seam)

	resp := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
		"provider": "openai", "base_url": srv.URL + "/v1", "api_key": "",
	})
	if resp["ok"] != true {
		t.Fatalf("keyless model list: %v", resp)
	}
	if a, _ := auth.Load().(string); a != "" {
		t.Fatalf("keyless model list sent Authorization %q", a)
	}

	resp = postJSON(t, s.testLLM, "/api/llm/test", map[string]any{
		"provider": "openai", "model": "qwen", "base_url": srv.URL + "/v1", "api_key": "", "streaming": false,
	})
	if resp["ok"] != true {
		t.Fatalf("keyless connection test: %v", resp)
	}
	if a, _ := auth.Load().(string); a == "Bearer sk-real-cloud-key" {
		t.Fatal("keyless connection test sent OPENAI_API_KEY")
	}

	before := hits.Load()
	for _, base := range []string{"", "https://api.openai.com/v1"} {
		resp = postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{"provider": "openai", "base_url": base, "api_key": ""})
		if resp["ok"] != false || resp["error"] != "no API Key provided" {
			t.Errorf("public OpenAI %q without a key: %v, want a key refusal", base, resp)
		}
		resp = postJSON(t, s.testLLM, "/api/llm/test", map[string]any{"provider": "openai", "model": "m", "base_url": base, "api_key": ""})
		if resp["ok"] != false || resp["error"] != "no API key provided" {
			t.Errorf("public OpenAI test %q without a key: %v, want a key refusal", base, resp)
		}
	}
	if hits.Load() != before {
		t.Fatal("a refused request reached the fake endpoint")
	}
}
