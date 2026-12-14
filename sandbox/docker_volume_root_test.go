package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestHostDirForDest(t *testing.T) {
	cases := []struct {
		name   string
		mounts []mountPair
		want   hostDir
		ok     bool
	}{
		{
			name:   "bind at the root",
			mounts: []mountPair{{Type: "bind", Source: "/opt/artex/data/tasks", Destination: "/app/data/tasks"}},
			want:   hostDir{Path: "/opt/artex/data/tasks"},
			ok:     true,
		},
		{
			name:   "bind of a parent",
			mounts: []mountPair{{Type: "bind", Source: "/opt/artex/data", Destination: "/app/data"}},
			want:   hostDir{Path: "/opt/artex/data/tasks"},
			ok:     true,
		},
		{
			name:   "volume of a parent",
			mounts: []mountPair{{Type: "volume", Name: "artex_data", Source: "/var/lib/docker/volumes/artex_data/_data", Destination: "/app/data"}},
			want:   hostDir{Path: "/var/lib/docker/volumes/artex_data/_data/tasks", Volume: "artex_data", Subpath: "tasks"},
			ok:     true,
		},
		{
			name:   "volume at the root",
			mounts: []mountPair{{Type: "volume", Name: "tasks", Source: "/var/lib/docker/volumes/tasks/_data", Destination: "/app/data/tasks"}},
			want:   hostDir{Path: "/var/lib/docker/volumes/tasks/_data", Volume: "tasks"},
			ok:     true,
		},
		{
			name: "longest destination wins",
			mounts: []mountPair{
				{Type: "volume", Name: "artex_data", Source: "/var/lib/docker/volumes/artex_data/_data", Destination: "/app/data"},
				{Type: "bind", Source: "/srv/tasks", Destination: "/app/data/tasks"},
			},
			want: hostDir{Path: "/srv/tasks"},
			ok:   true,
		},
		{
			name: "sibling prefix and other types ignored",
			mounts: []mountPair{
				{Type: "bind", Source: "/opt/x", Destination: "/app/data/task"},
				{Type: "tmpfs", Destination: "/app/data"},
				{Type: "volume", Source: "/var/lib/docker/volumes/anon/_data", Destination: "/app"},
				{Type: "bind", Source: "/", Destination: "/"},
			},
			ok: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newExtraBindsBackend(t, DockerConfig{WorkspaceRoot: "/app/data/tasks"}, selfMountsHandlerFunc(tc.mounts))
			got, ok := b.hostDirForDest(context.Background(), "/app/data/tasks")
			if ok != tc.ok || got != tc.want {
				t.Fatalf("hostDirForDest = %#v, %v; want %#v, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestAddMount(t *testing.T) {
	hc := map[string]any{}
	addMount(hc, hostDir{Path: "/opt/artex/data/tasks/t1"}, "/workspace", false)
	addMount(hc, hostDir{Path: "/var/lib/docker/volumes/artex_data/_data/tasks/t1", Volume: "artex_data", Subpath: "tasks/t1"}, "/workspace", false)
	addMount(hc, hostDir{Path: "/var/lib/docker/volumes/v/_data", Volume: "v"}, "/ca", true)
	if want := []string{"/opt/artex/data/tasks/t1:/workspace:rw"}; !reflect.DeepEqual(hc["Binds"], want) {
		t.Fatalf("Binds = %#v, want %#v", hc["Binds"], want)
	}
	want := []map[string]any{
		{"Type": "volume", "Source": "artex_data", "Target": "/workspace", "ReadOnly": false, "VolumeOptions": map[string]any{"Subpath": "tasks/t1"}},
		{"Type": "volume", "Source": "v", "Target": "/ca", "ReadOnly": true},
	}
	if !reflect.DeepEqual(hc["Mounts"], want) {
		t.Fatalf("Mounts = %#v, want %#v", hc["Mounts"], want)
	}
}

type recordedHostConfig struct {
	Binds  []string
	Mounts []struct {
		Type          string
		Source        string
		Target        string
		ReadOnly      bool
		VolumeOptions *struct{ Subpath string }
	}
}

// ensureTaskSpecsHandler is ensureTaskBindsHandler that answers GET /version
// with apiVersion and records the whole HostConfig of each container the runner
// creates, by container name prefix.
func ensureTaskSpecsHandler(mounts []mountPair, apiVersion string, created map[string]recordedHostConfig) http.HandlerFunc {
	var binds []string
	inner := ensureTaskBindsHandler(mounts, &binds)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/version" {
			_ = json.NewEncoder(w).Encode(map[string]string{"ApiVersion": apiVersion})
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/containers/create" {
			var spec struct{ HostConfig recordedHostConfig }
			_ = json.NewDecoder(r.Body).Decode(&spec)
			name := r.URL.Query().Get("name")
			created[strings.SplitN(name, "-", 3)[1]] = spec.HostConfig
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": name})
			return
		}
		inner(w, r)
	}
}

func TestEnsureTaskMountsVolumeSubpaths(t *testing.T) {
	// The Docker Desktop overlay mounts the data volume at the parent of the
	// workspace and audit roots. The worker and the proxy then mount their task's
	// directories as subpaths of that volume, the one the panel uses, instead of
	// binding a host path the panel never sees.
	wsRoot, auditRoot, _, _, _ := extraBindsTestDirs(t)
	dataRoot := filepath.Dir(wsRoot)
	created := map[string]recordedHostConfig{}
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: wsRoot,
		AuditRoot:     auditRoot,
	}, ensureTaskSpecsHandler([]mountPair{
		{Type: "volume", Name: "artex_data", Source: "/var/lib/docker/volumes/artex_data/_data", Destination: dataRoot},
	}, "1.47", created))

	if _, err := b.ensureTask(context.Background(), "t1", nil, nil, nil); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	check := func(component, target, subpath string) {
		t.Helper()
		hc, ok := created[component]
		if !ok {
			t.Fatalf("no %s container created: %v", component, created)
		}
		if len(hc.Binds) != 0 {
			t.Fatalf("%s Binds = %#v, want none", component, hc.Binds)
		}
		if len(hc.Mounts) != 1 {
			t.Fatalf("%s Mounts = %#v, want one", component, hc.Mounts)
		}
		m := hc.Mounts[0]
		if m.Type != "volume" || m.Source != "artex_data" || m.Target != target || m.ReadOnly || m.VolumeOptions == nil || m.VolumeOptions.Subpath != subpath {
			t.Fatalf("%s mount = %+v, want volume artex_data subpath %s at %s", component, m, subpath, target)
		}
	}
	check("worker", "/workspace", filepath.Join(filepath.Base(wsRoot), "t1"))
	check("egress", "/audit", filepath.Join(filepath.Base(auditRoot), "t1"))
}

func TestVolumeRootPolicy(t *testing.T) {
	// A volume-backed workspace has no host sibling keys directory to derive, and
	// the volume's data path is refused to extra binds like a host root is.
	t.Setenv(EnvWorkerExtraBindRoots, "")
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: "/app/data/tasks",
		AuditRoot:     "/app/data/egress-audit",
		KeysRoot:      "/app/keys",
	}, selfMountsHandlerFunc([]mountPair{
		{Type: "volume", Name: "artex_data", Source: "/var/lib/docker/volumes/artex_data/_data", Destination: "/app/data"},
	}))
	ctx := context.Background()
	if got := b.resolveHostKeysRoot(ctx); got != "" {
		t.Fatalf("keys root derived from a volume = %q, want none", got)
	}
	p := b.buildExtraBindPolicy(ctx)
	for _, want := range []string{
		"/var/lib/docker/volumes/artex_data/_data/tasks",
		"/var/lib/docker/volumes/artex_data/_data/egress-audit",
		"/var/lib/docker/volumes/artex_data/_data",
	} {
		if !pathInSlice(p.refusedHostRoots, want) {
			t.Fatalf("refusedHostRoots missing %s: %v", want, p.refusedHostRoots)
		}
	}
}

func TestEnsureTaskRefusesSubpathOnOldEngine(t *testing.T) {
	// An engine before API 1.45 ignores VolumeOptions.Subpath and would mount the
	// whole data volume into the container, so no container is created.
	wsRoot, auditRoot, _, _, _ := extraBindsTestDirs(t)
	created := map[string]recordedHostConfig{}
	b := newExtraBindsBackend(t, DockerConfig{
		WorkspaceRoot: wsRoot,
		AuditRoot:     auditRoot,
	}, ensureTaskSpecsHandler([]mountPair{
		{Type: "volume", Name: "artex_data", Source: "/var/lib/docker/volumes/artex_data/_data", Destination: filepath.Dir(wsRoot)},
	}, "1.44", created))

	_, err := b.ensureTask(context.Background(), "t1", nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "older than 1.45") {
		t.Fatalf("ensureTask error = %v, want the engine API refusal", err)
	}
	if len(created) != 0 {
		t.Fatalf("containers created on an old engine: %v", created)
	}
}

func TestAPIVersionAtLeast(t *testing.T) {
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"1.45", true}, {"1.47", true}, {"1.100", true}, {"2.0", true},
		{"1.44", false}, {"1.9", false}, {"0.99", false}, {"", false}, {"1", false}, {"x.45", false},
	} {
		if got := apiVersionAtLeast(tc.v, minSubpathAPI); got != tc.want {
			t.Errorf("apiVersionAtLeast(%q) = %v, want %v", tc.v, got, tc.want)
		}
	}
}
