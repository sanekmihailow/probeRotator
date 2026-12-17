package deliver

import (
	"bytes"
	"encoding/base64"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	log "github.com/go-pkgz/lgr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/deliver/mocks"
	"github.com/sanekmihailow/proberotator/pkg/executor"
	"github.com/sanekmihailow/proberotator/pkg/integration"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

// TestDebugLogsHaveNoSecrets runs an agent sync with nginx install at debug level and checks
// the log tells what happened without the agent token or the private key.
func TestDebugLogsHaveNoSecrets(t *testing.T) {
	var buf bytes.Buffer
	log.Setup(log.Out(&buf), log.Debug)
	t.Cleanup(func() { log.Setup() })

	t.Setenv("TOKEN_WEB2", "token-of-web2-agent")
	t.Setenv("TOKEN_WEB3", "token-of-web3-agent")
	t.Setenv("TOKEN_WEB4", "token-of-web4-agent")
	b := testBundle(t)
	st := &mocks.CertStoreMock{LoadFunc: func(string) (bundle.Bundle, store.Meta, error) { return b, store.Meta{}, nil }}
	srv := Server{Certificates: agentCerts(), Store: st, AllowPlainHTTP: true}
	require.NoError(t, srv.Init())
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	dir := t.TempDir()
	a := Agent{Server: ts.URL, Token: "token-of-web2-agent", Executor: executor.Local{},
		Certificates: []config.AgentCertificate{{Name: "example", Config: integration.Config{Type: "nginx",
			Nginx: &integration.FileOptions{CertPath: filepath.Join(dir, "a.crt"), KeyPath: filepath.Join(dir, "a.key"),
				TestCmd: "true", ReloadCmd: "true"}}}}}
	require.NoError(t, a.Sync(t.Context()))
	require.NoError(t, a.Sync(t.Context()))
	bad := a
	bad.Token = "wrong-token-value"
	_ = bad.Sync(t.Context())

	out := buf.String()
	for _, want := range []string{"DEBUG", "GET " + ts.URL + "/v1/certs/example", "local: ", "already has fingerprint", "unauthorized request"} {
		assert.Contains(t, out, want)
	}
	for _, secret := range []string{"token-of-web2-agent", "wrong-token-value", "PRIVATE KEY",
		base64.StdEncoding.EncodeToString(b.Key)[:40], keyBody(b.Key)} {
		assert.NotContains(t, out, secret, "debug log must not leak secrets")
	}
}

// keyBody returns a line from the middle of a pem key.
func keyBody(keyPEM []byte) string {
	lines := strings.Split(strings.TrimSpace(string(keyPEM)), "\n")
	return lines[len(lines)/2]
}
