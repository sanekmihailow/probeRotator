package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

// TestAgentCmd_FromDaemonOverTLS starts the daemon with https and a certificate already in
// the store, then runs "agent --once" that trusts the daemon's ca and installs the certificate.
func TestAgentCmd_FromDaemonOverTLS(t *testing.T) {
	t.Setenv("SELECTEL_API_TOKEN", "token")
	t.Setenv("PROBEROTATOR_AGENT_WEB2_TOKEN", "token-of-web2-agent")
	dir := t.TempDir()

	// api certificate of the daemon, the agent trusts it as its ca
	apiCert, apiKey, err := bundle.SelfSigned([]string{"localhost"}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	apiCertFile, apiKeyFile := filepath.Join(dir, "api.crt"), filepath.Join(dir, "api.key")
	require.NoError(t, os.WriteFile(apiCertFile, apiCert, 0o600))
	require.NoError(t, os.WriteFile(apiKeyFile, apiKey, 0o600))

	// the certificate the agent has to install, already issued and stored
	certPEM, keyPEM, err := bundle.SelfSigned([]string{"example.com"}, time.Now().AddDate(0, 0, 60))
	require.NoError(t, err)
	issued, err := bundle.New("example", []string{"example.com"}, certPEM, keyPEM, nil)
	require.NoError(t, err)
	st, err := store.New(filepath.Join(dir, "st"))
	require.NoError(t, err)
	require.NoError(t, st.Save(issued, time.Now(), nil))

	expiry := issued.NotAfter.Unix()
	bb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "probe_success 1\nprobe_ssl_earliest_cert_expiry %d\n", expiry)
	}))
	defer bb.Close()
	cfg := filepath.Join(dir, "config.yml")
	require.NoError(t, os.WriteFile(cfg, []byte(`
probe:
  blackbox: {url: "`+bb.URL+`", module: tls_expiry}
acme: {email: admin@example.com}
dns: {default_provider: selectel}
certificates:
  - name: example
    domains: [example.com]
    probe_targets: ["example.com:443"]
    targets: [{transport: agent, agent_id: web2, token_env: PROBEROTATOR_AGENT_WEB2_TOKEN}]
`), 0o600))

	addr := freeAddr(t)
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	d := daemonCmd{configOpts: configOpts{Config: cfg, RenewBeforeDays: 30}, storageOpts: storageOpts{Storage: filepath.Join(dir, "st")},
		issuerOpts: issuerOpts{Issuer: issuerLib}, Interval: time.Hour, Listen: addr, TLSCert: apiCertFile, TLSKey: apiKeyFile}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.run(ctx) }()

	installDir := t.TempDir()
	agentCfg := filepath.Join(dir, "agent.yml")
	require.NoError(t, os.WriteFile(agentCfg, []byte(fmt.Sprintf(`
certificates:
  - name: example
    integration: nginx
    nginx: {cert_path: %s/example.crt, key_path: %s/example.key, test_cmd: "true", reload_cmd: "touch %s/reloaded"}
`, installDir, installDir, installDir)), 0o600))

	a := agentCmd{Config: agentCfg, Server: "https://localhost:" + port, Token: "token-of-web2-agent", CACert: apiCertFile, Once: true}
	require.Eventually(t, func() bool { return a.run(t.Context()) == nil }, 10*time.Second, 100*time.Millisecond)

	got, err := os.ReadFile(filepath.Join(installDir, "example.crt")) //nolint:gosec // test path
	require.NoError(t, err)
	fp, err := bundle.Fingerprint(got)
	require.NoError(t, err)
	assert.Equal(t, issued.Fingerprint, fp)
	assert.FileExists(t, filepath.Join(installDir, "reloaded"))

	t.Run("agent without the ca refuses the daemon's certificate", func(t *testing.T) {
		noCA := a
		noCA.CACert = ""
		err := noCA.run(t.Context())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "certificate")
	})

	cancel()
	require.NoError(t, <-done)
}

func TestAgentCmd_Errors(t *testing.T) {
	tbl := []struct {
		name    string
		cmd     agentCmd
		wantErr string
	}{
		{name: "no server", cmd: agentCmd{Token: "t"}, wantErr: "server url and token are required"},
		{name: "no token", cmd: agentCmd{Server: "https://r"}, wantErr: "server url and token are required"},
		{name: "bad url", cmd: agentCmd{Server: "ftp://r", Token: "t"}, wantErr: "is not an http(s) url"},
		{name: "missing config", cmd: agentCmd{Server: "https://r", Token: "t", Config: "/nope.yml"}, wantErr: "failed to read config"},
		{name: "bad ca", cmd: agentCmd{Server: "https://r", Token: "t", Config: "../../pkg/config/testdata/agent.yml", CACert: "/nope"},
			wantErr: "failed to read ca cert"},
		{name: "short interval", cmd: agentCmd{Server: "https://r", Token: "t", Config: "../../pkg/config/testdata/agent.yml",
			Interval: time.Second}, wantErr: "interval 1s is too short"},
		{name: "remote over http", cmd: agentCmd{Server: "http://r", Token: "t", Remote: true}, wantErr: "plain http is refused"},
		{name: "remote as root", cmd: agentCmd{Server: "https://r", Token: "t", Remote: true, geteuid: func() int { return 0 }},
			wantErr: "not as root"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorContains(t, tt.cmd.run(t.Context()), tt.wantErr)
		})
	}
}
