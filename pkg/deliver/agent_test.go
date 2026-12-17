package deliver

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/deliver/mocks"
	"github.com/sanekmihailow/proberotator/pkg/executor"
	"github.com/sanekmihailow/proberotator/pkg/integration"
	"github.com/sanekmihailow/proberotator/pkg/store"

	"net/http/httptest"
)

// TestAgent_Sync runs the agent against the real server handler and installs certificates
// with the nginx integration into a temp dir.
func TestAgent_Sync(t *testing.T) {
	t.Setenv("TOKEN_WEB2", "token-of-web2-agent")
	t.Setenv("TOKEN_WEB3", "token-of-web3-agent")
	t.Setenv("TOKEN_WEB4", "token-of-web4-agent")

	var current atomic.Pointer[bundle.Bundle]
	first := testBundle(t)
	current.Store(&first)
	st := &mocks.CertStoreMock{LoadFunc: func(name string) (bundle.Bundle, store.Meta, error) {
		if name != "example" {
			return bundle.Bundle{}, store.Meta{}, store.ErrNotFound
		}
		return *current.Load(), store.Meta{}, nil
	}}
	srv := Server{Certificates: agentCerts(), Store: st, AllowPlainHTTP: true}
	require.NoError(t, srv.Init())
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	dir := t.TempDir()
	reloadLog := filepath.Join(dir, "reload.log")
	nginx := func(name string) config.AgentCertificate {
		return config.AgentCertificate{Name: name, Config: integration.Config{Type: "nginx", Nginx: &integration.FileOptions{
			CertPath: filepath.Join(dir, name+".crt"), KeyPath: filepath.Join(dir, name+".key"), TestCmd: "true",
			ReloadCmd: "echo reloaded >> " + executor.Quote(reloadLog)}}}
	}
	reloads := func() int {
		data, _ := os.ReadFile(reloadLog) //nolint:gosec // test path
		return strings.Count(string(data), "reloaded")
	}
	a := Agent{Server: ts.URL, Token: "token-of-web2-agent", Executor: executor.Local{},
		Certificates: []config.AgentCertificate{nginx("example"), nginx("pending")}}

	t.Run("first sync installs, not issued one is skipped", func(t *testing.T) {
		require.NoError(t, a.Sync(t.Context()))
		assertInstalled(t, filepath.Join(dir, "example.crt"), first)
		assert.NoFileExists(t, filepath.Join(dir, "pending.crt"))
		assert.Equal(t, 1, reloads())
	})

	t.Run("unchanged certificate is not downloaded again", func(t *testing.T) {
		before := len(st.LoadCalls())
		require.NoError(t, a.Sync(t.Context()))
		assert.Equal(t, 1, reloads())
		assert.Len(t, st.LoadCalls(), before+2, "server is asked, answers 304")
	})

	t.Run("new certificate is installed", func(t *testing.T) {
		second := testBundle(t)
		current.Store(&second)
		require.NoError(t, a.Sync(t.Context()))
		assertInstalled(t, filepath.Join(dir, "example.crt"), second)
		assert.Equal(t, 2, reloads())
	})

	t.Run("agent restarted with the same cert on disk does not reload", func(t *testing.T) {
		restarted := Agent{Server: ts.URL, Token: "token-of-web2-agent", Executor: executor.Local{},
			Certificates: []config.AgentCertificate{nginx("example")}}
		require.NoError(t, restarted.Sync(t.Context()))
		assert.Equal(t, 2, reloads(), "nginx integration skips the same fingerprint")
	})

	t.Run("wrong token", func(t *testing.T) {
		bad := Agent{Server: ts.URL, Token: "token-of-web4-agent", Executor: executor.Local{},
			Certificates: []config.AgentCertificate{nginx("example")}}
		require.ErrorContains(t, bad.Sync(t.Context()), "example: rotator answered 401")
	})

	t.Run("server unreachable", func(t *testing.T) {
		down := Agent{Server: "http://127.0.0.1:1", Token: "x", Executor: executor.Local{},
			Certificates: []config.AgentCertificate{nginx("example")}}
		require.ErrorContains(t, down.Sync(t.Context()), "failed to fetch")
	})
}

func TestAgent_RejectsBadAnswer(t *testing.T) {
	t.Setenv("TOKEN_WEB2", "token-of-web2-agent")
	t.Setenv("TOKEN_WEB3", "token-of-web3-agent")
	t.Setenv("TOKEN_WEB4", "token-of-web4-agent")
	b := testBundle(t)
	other := testBundle(t)
	b.Cert = other.Cert // cert from another bundle: fingerprint no longer matches the etag
	st := &mocks.CertStoreMock{LoadFunc: func(string) (bundle.Bundle, store.Meta, error) { return b, store.Meta{}, nil }}
	srv := Server{Certificates: agentCerts(), Store: st, AllowPlainHTTP: true}
	require.NoError(t, srv.Init())
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	a := Agent{Server: ts.URL, Token: "token-of-web2-agent", Executor: &mocks.RemoteExecutorMock{},
		Certificates: []config.AgentCertificate{{Name: "example", Config: integration.Config{Type: "nginx",
			Nginx: &integration.FileOptions{CertPath: "/a.crt", KeyPath: "/a.key"}}}}}
	require.ErrorContains(t, a.Sync(t.Context()), "doesn't match etag")
}

func assertInstalled(t *testing.T, path string, want bundle.Bundle) {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // test path
	require.NoError(t, err)
	fp, err := bundle.Fingerprint(data)
	require.NoError(t, err)
	assert.Equal(t, want.Fingerprint, fp)
}
