package server

import (
	"context"
	"net/netip"
	"testing"
)

// By default a self-hosted model on loopback, RFC1918, unique-local or shared
// (CGNAT) addresses works without configuration, typed as an IP literal or
// reached through a name. Link-local, instance-metadata and reserved addresses
// stay refused, both when validating the URL and when dialing.
func TestLLMModelsPrivateEndpointsAllowedByDefault(t *testing.T) {
	t.Setenv(LLMPublicOnlyEnv, "")
	t.Setenv(LLMPrivateEndpointsEnv, "")
	ctx := context.Background()
	s := &Server{modelLookupIP: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.168.0.231")}, nil
	}}
	g := newModelURLGuard(s)

	for _, raw := range []string{
		"http://192.168.0.231:8000/v1",
		"http://10.1.2.3:11434/v1",
		"http://172.17.0.1:8000/v1",
		"http://127.0.0.1:8000/v1",
		"http://localhost:11434/v1",
		"http://[fd00::5]:8000/v1",
		"http://100.64.1.2:8000/v1",
		"http://models.lan:8000/v1",
	} {
		if _, err := g.validateURL(ctx, raw, "endpoint"); err != nil {
			t.Errorf("%s: refused (%v), want allowed by default", raw, err)
		}
	}
	for _, addr := range []string{"192.168.0.231:8000", "10.1.2.3:11434", "127.0.0.1:8000", "[fd00::5]:8000"} {
		if err := g.blockDial("tcp", addr, nil); err != nil {
			t.Errorf("dial %s: refused (%v), want allowed by default", addr, err)
		}
	}

	for _, raw := range []string{
		"http://169.254.169.254/v1",
		"http://[fe80::1]/v1",
		"http://240.0.0.1/v1",
		"http://0.0.0.0:8000/v1",
		"http://[64:ff9b::a9fe:a9fe]/v1", // NAT64 of 169.254.169.254
	} {
		if _, err := g.validateURL(ctx, raw, "endpoint"); err == nil {
			t.Errorf("%s: allowed, want refused in every mode", raw)
		}
	}
	for _, addr := range []string{"169.254.169.254:80", "[fe80::1]:80", "240.0.0.1:80", "0.0.0.0:8000"} {
		if err := g.blockDial("tcp", addr, nil); err == nil {
			t.Errorf("dial %s: allowed, want refused in every mode", addr)
		}
	}

	meta := &Server{modelLookupIP: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}}
	if _, err := newModelURLGuard(meta).validateURL(ctx, "http://metadata.internal/v1", "endpoint"); err == nil {
		t.Error("name resolving to the metadata address: allowed, want refused")
	}
}

// ARTEX_LLM_PUBLIC_ONLY restores the strict policy.
func TestLLMModelsPublicOnlyRefusesPrivate(t *testing.T) {
	t.Setenv(LLMPublicOnlyEnv, "true")
	t.Setenv(LLMPrivateEndpointsEnv, "10.1.2.3:11434")
	g := newModelURLGuard(&Server{})
	if _, err := g.validateURL(context.Background(), "http://192.168.0.231:8000/v1", "endpoint"); err == nil {
		t.Error("private literal under public-only: allowed, want refused")
	}
	if _, err := g.validateURL(context.Background(), "http://10.1.2.3:11434/v1", "endpoint"); err != nil {
		t.Errorf("allow-listed endpoint under public-only: refused (%v)", err)
	}
}
