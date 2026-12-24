package integration

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type apiCall struct {
	method, path, contentType, auth string
	body                            map[string]any
}

// fakeKubeAPI is an api server that keeps one secret and records the calls.
type fakeKubeAPI struct {
	mu     sync.Mutex
	calls  []apiCall
	secret map[string]any // nil when the secret doesn't exist
	deny   bool           // answer 403 to patches
	broken string         // path that answers 404 to patches
}

func (f *fakeKubeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	call := apiCall{method: r.Method, path: r.URL.RequestURI(), contentType: r.Header.Get("Content-Type"), auth: r.Header.Get("Authorization")}
	if data, _ := io.ReadAll(r.Body); len(data) > 0 {
		_ = json.Unmarshal(data, &call.body)
	}
	f.calls = append(f.calls, call)
	switch {
	case r.Method == http.MethodGet && f.secret == nil:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"kind":"Status","message":"secrets \"web-tls\" not found"}`))
	case r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(f.secret)
	case f.deny:
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"kind":"Status","message":"secrets \"web-tls\" is forbidden: User cannot patch"}`))
	case r.URL.Path == f.broken:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"kind":"Status","message":"workload not found"}`))
	case call.contentType == "application/merge-patch+json":
		f.secret["metadata"] = call.body["metadata"] // a null annotation decodes to an empty string
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == "/api/v1/namespaces/web/secrets/web-tls":
		f.secret = maps.Clone(call.body) // later patches must not change the recorded call
		_ = json.NewEncoder(w).Encode(call.body)
	default:
		_, _ = w.Write([]byte(`{}`))
	}
}

// serviceAccount writes token, ca and namespace files like the kubelet mounts them.
func serviceAccount(t *testing.T, ts *httptest.Server, namespace string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "token"), []byte("sa-token\n"), 0o600))
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "namespace"), []byte(namespace), 0o600))
	return dir
}

func TestKubernetesAPI_Deploy(t *testing.T) {
	api := &fakeKubeAPI{}
	ts := httptest.NewTLSServer(api)
	defer ts.Close()

	k, err := NewKubernetesAPI(KubernetesOptions{Secret: "web-tls", Restart: []string{"deployment/web", "StatefulSet/db"}, InCluster: true})
	require.NoError(t, err)
	k.saDir, k.server = serviceAccount(t, ts, "web"), ts.URL
	k.now = func() time.Time { return time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC) }
	b := testBundle(t)

	changed, err := k.Deploy(t.Context(), nil, b)
	require.NoError(t, err)
	assert.True(t, changed)
	require.Len(t, api.calls, 5)
	assert.Equal(t, "GET /api/v1/namespaces/web/secrets/web-tls", api.calls[0].method+" "+api.calls[0].path)
	apply := api.calls[1]
	assert.Equal(t, "PATCH /api/v1/namespaces/web/secrets/web-tls?fieldManager=proberotator&force=true", apply.method+" "+apply.path)
	assert.Equal(t, "application/apply-patch+yaml", apply.contentType)
	assert.Equal(t, "Bearer sa-token", apply.auth, "token from the service account, trimmed")
	assert.Equal(t, "kubernetes.io/tls", apply.body["type"])
	data := apply.body["data"].(map[string]any)
	assert.Equal(t, base64.StdEncoding.EncodeToString(b.Key), data["tls.key"])
	assert.Equal(t, "PATCH /apis/apps/v1/namespaces/web/deployments/web", api.calls[2].method+" "+api.calls[2].path)
	assert.Equal(t, "application/strategic-merge-patch+json", api.calls[2].contentType)
	assert.Contains(t, mustJSON(t, api.calls[2].body), `"kubectl.kubernetes.io/restartedAt":"2026-12-17T10:00:00Z"`)
	assert.Equal(t, "PATCH /apis/apps/v1/namespaces/web/statefulsets/db", api.calls[3].method+" "+api.calls[3].path)
	assert.Contains(t, mustJSON(t, apply.body), `"proberotator/restart-pending":"deployment/web,StatefulSet/db"`)
	assert.Equal(t, "PATCH /api/v1/namespaces/web/secrets/web-tls", api.calls[4].method+" "+api.calls[4].path)
	assert.JSONEq(t, `{"metadata":{"annotations":{"proberotator/restart-pending":null}}}`, mustJSON(t, api.calls[4].body))

	changed, err = k.Deploy(t.Context(), nil, b)
	require.NoError(t, err)
	assert.False(t, changed, "secret holds the certificate already")
	assert.Len(t, api.calls, 6, "only a get")

	api.deny = true
	_, err = k.Deploy(t.Context(), nil, testBundle(t))
	require.ErrorContains(t, err, "403 secrets \"web-tls\" is forbidden")
}

func TestKubernetesAPI_DeployRetriesFailedRestart(t *testing.T) {
	const web, db = "/apis/apps/v1/namespaces/web/deployments/web", "/apis/apps/v1/namespaces/web/statefulsets/db"
	api := &fakeKubeAPI{broken: db}
	ts := httptest.NewTLSServer(api)
	defer ts.Close()
	k, err := NewKubernetesAPI(KubernetesOptions{Secret: "web-tls", Restart: []string{"statefulset/db", "deployment/web"}, InCluster: true})
	require.NoError(t, err)
	k.saDir, k.server = serviceAccount(t, ts, "web"), ts.URL
	b := testBundle(t)
	restarts := func(path string) (n int) {
		for _, c := range api.calls {
			if c.path == path {
				n++
			}
		}
		return n
	}

	changed, err := k.Deploy(t.Context(), nil, b)
	require.ErrorContains(t, err, "failed to restart statefulset/db")
	assert.False(t, changed)
	assert.Equal(t, 1, restarts(web), "one failure doesn't stop the others")

	_, err = k.Deploy(t.Context(), nil, b)
	require.ErrorContains(t, err, "failed to restart statefulset/db", "the error must not disappear while the restart fails")

	api.broken = ""
	changed, err = k.Deploy(t.Context(), nil, b)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, 3, restarts(db))
	assert.Equal(t, 1, restarts(web), "a restarted workload is not restarted again")

	changed, err = k.Deploy(t.Context(), nil, b)
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Equal(t, 3, restarts(db), "nothing is pending")
}

func TestKubernetesAPI_Errors(t *testing.T) {
	tbl := []struct {
		name    string
		opts    KubernetesOptions
		wantErr string
	}{
		{name: "no secret", opts: KubernetesOptions{InCluster: true}, wantErr: "secret is required"},
		{name: "kubectl with in_cluster", opts: KubernetesOptions{Secret: "s", Kubectl: "kubectl", InCluster: true},
			wantErr: "don't apply with in_cluster"},
		{name: "bad restart", opts: KubernetesOptions{Secret: "s", Restart: []string{"pod/web"}, InCluster: true},
			wantErr: `restart "pod/web"`},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewKubernetesAPI(tt.opts)
			require.ErrorContains(t, err, tt.wantErr)
		})
	}

	t.Run("not in a pod", func(t *testing.T) {
		t.Setenv("KUBERNETES_SERVICE_HOST", "")
		k, err := NewKubernetesAPI(KubernetesOptions{Secret: "s", InCluster: true})
		require.NoError(t, err)
		_, err = k.Deploy(t.Context(), nil, testBundle(t))
		require.ErrorContains(t, err, "the agent is not in a pod")
	})

	t.Run("config picks the api client", func(t *testing.T) {
		in, err := New(Config{Type: "kubernetes", Kubernetes: &KubernetesOptions{Secret: "s", InCluster: true}})
		require.NoError(t, err)
		assert.IsType(t, &KubernetesAPI{}, in)
		out, err := New(Config{Type: "kubernetes", Kubernetes: &KubernetesOptions{Secret: "s"}})
		require.NoError(t, err)
		assert.IsType(t, &Kubernetes{}, out)
	})
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	return string(data)
}
