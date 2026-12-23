package mcptools

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fakeAPI struct{ calls []string }

func (f *fakeAPI) Do(_ context.Context, method, path string, body any) (string, error) {
	call := method + " " + path
	if body != nil {
		b, _ := json.Marshal(body)
		call += " " + string(b)
	}
	f.calls = append(f.calls, call)
	return "ok", nil
}

func connect(t *testing.T, api API) *mcp.ClientSession {
	t.Helper()
	clientSide, serverSide := mcp.NewInMemoryTransports()
	server, err := NewServer(api, &mcp.Implementation{Name: "artex", Version: "test"}).Connect(t.Context(), serverSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(), clientSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Wait() })
	return client
}

func TestToolList(t *testing.T) {
	list, err := connect(t, &fakeAPI{}).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var readOnly, actions []string
	for _, tool := range list.Tools {
		if tool.Annotations.ReadOnlyHint {
			readOnly = append(readOnly, tool.Name)
		} else {
			actions = append(actions, tool.Name)
		}
	}
	slices.Sort(readOnly)
	slices.Sort(actions)
	wantReadOnly := []string{
		"artex_get_finding", "artex_get_finding_traffic", "artex_get_task", "artex_get_task_coverage",
		"artex_get_task_egress", "artex_get_task_frontier", "artex_get_task_report", "artex_health",
		"artex_list_finding_retests", "artex_list_findings", "artex_list_tasks",
	}
	wantActions := []string{"artex_create_task", "artex_start_finding_retest", "artex_update_finding_status"}
	if !slices.Equal(readOnly, wantReadOnly) || !slices.Equal(actions, wantActions) {
		t.Errorf("read-only %v\nactions %v", readOnly, actions)
	}
}

func TestToolRequests(t *testing.T) {
	cases := []struct {
		tool, args string
		want       string // the API call, or an error text after "error: "
	}{
		{"artex_health", `{}`, "GET /api/health"},
		{"artex_list_tasks", `{}`, "GET /api/tasks"},
		{"artex_get_task", `{"task_id":" 12 "}`, "GET /api/tasks/12"},
		{"artex_get_task", `{"task_id":"../etc/passwd"}`, "error: positive integer"},
		{"artex_get_task", `{}`, "error: task_id"},
		{"artex_get_task", `{"task_id":"1","extra":1}`, "error: extra"},
		{"artex_create_task", `{"description":"d","goal":"g","task_mode":"coverage","coverage_profile":"web_api"}`,
			`POST /api/tasks {"coverage_profile":"web_api","description":"d","goal":"g","name":"","target_gate":true,"task_mode":"coverage","turbo":false}`},
		{"artex_create_task", `{"name":null,"description":"d","goal":"g","task_mode":"","coverage_profile":""}`,
			`POST /api/tasks {"description":"d","goal":"g","name":"","target_gate":true,"turbo":false}`},
		{"artex_create_task", `{"description":"","goal":"g"}`, "error: description"},
		{"artex_create_task", `[]`, "error: object"},
		{"artex_create_task", `{"description":" ","goal":"g"}`, "error: required"},
		{"artex_create_task", `{"description":"d","goal":"g","task_mode":"other"}`, "error: enum"},
		{"artex_list_findings", `{}`, "GET /api/exploration/findings"},
		{"artex_list_findings", `{"task_id":"12"}`, "GET /api/exploration/findings?task=12"},
		{"artex_get_finding", `{"finding_id":"9"}`, "GET /api/exploration/findings/9"},
		{"artex_get_finding", `{"finding_id":"0"}`, "error: positive integer"},
		{"artex_get_finding_traffic", `{"finding_id":"9"}`, "GET /api/exploration/findings/9/traffic"},
		{"artex_get_finding_traffic", `{"finding_id":"9","binding_id":"4"}`, "GET /api/exploration/findings/9/traffic/4"},
		{"artex_get_finding_traffic", `{"finding_id":"9","binding_id":"4","side":"response","offset":8192}`,
			"GET /api/exploration/findings/9/traffic/4/body?offset=8192&side=response"},
		{"artex_get_finding_traffic", `{"finding_id":"9","side":"response"}`, "error: need a binding_id"},
		{"artex_get_finding_traffic", `{"finding_id":"9","binding_id":"4","offset":5}`, "error: needs a side"},
		{"artex_get_finding_traffic", `{"finding_id":"9","binding_id":"4","side":"response&download=1"}`, "error: enum"},
		{"artex_list_finding_retests", `{"finding_id":"9"}`, "GET /api/exploration/findings/9/retests"},
		{"artex_update_finding_status", `{"finding_id":"9","status":"fixed"}`, `PATCH /api/exploration/findings/9 {"status":"fixed"}`},
		{"artex_update_finding_status", `{"finding_id":"9","status":"deleted"}`, "error: enum"},
		{"artex_start_finding_retest", `{"finding_id":"9","notes":"verify fix"}`, `POST /api/exploration/findings/9/retests {"notes":"verify fix"}`},
		{"artex_start_finding_retest", `{"finding_id":"9"}`, `POST /api/exploration/findings/9/retests {}`},
		{"artex_get_task_coverage", `{"task_id":"12"}`, "GET /api/tasks/12/coverage"},
		{"artex_get_task_frontier", `{"task_id":"12","limit":25}`, "GET /api/tasks/12/coverage/frontier?limit=25"},
		{"artex_get_task_frontier", `{"task_id":"12","limit":201}`, "error: maximum"},
		{"artex_get_task_egress", `{"task_id":"12"}`, "GET /api/tasks/12/egress"},
		{"artex_get_task_report", `{"task_id":"12"}`, "GET /api/report?task=12"},
	}
	api := &fakeAPI{}
	client := connect(t, api)
	for _, tc := range cases {
		api.calls = nil
		res, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: tc.tool, Arguments: json.RawMessage(tc.args)})
		var got string
		switch {
		case err != nil:
			got = "error: " + err.Error()
		case res.IsError:
			got = "error: " + res.Content[0].(*mcp.TextContent).Text
		default:
			got = strings.Join(api.calls, "; ")
		}
		if message, isErr := strings.CutPrefix(tc.want, "error: "); isErr {
			if !strings.HasPrefix(got, "error: ") || !strings.Contains(got, message) || len(api.calls) != 0 {
				t.Errorf("%s %s = %q (calls %v), want an error with %q", tc.tool, tc.args, got, api.calls, message)
			}
		} else if got != tc.want {
			t.Errorf("%s %s = %q, want %q", tc.tool, tc.args, got, tc.want)
		}
	}
}

func TestReadResponse(t *testing.T) {
	redact := func(s string) string { return strings.ReplaceAll(s, "secret", "***") }
	if got, err := ReadResponse(200, []byte("body secret"), redact); err != nil || got != "body secret" {
		t.Errorf("200: %q, %v", got, err)
	}
	long, err := ReadResponse(200, []byte(strings.Repeat("a", MaxResponseBytes-1)+"한"), redact)
	if err != nil || !strings.HasSuffix(long, "a\n[response truncated at 512 KiB]") {
		t.Errorf("long body ends with %q, %v", long[max(0, len(long)-60):], err)
	}
	for status, want := range map[int]string{302: "redirect", 404: "HTTP 404: *** gone"} {
		if _, err := ReadResponse(status, []byte("secret gone"), redact); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%d: %v, want %q", status, err, want)
		}
	}
}
