package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/internal/pebbletest"
	"github.com/sanekmihailow/proberotator/internal/sshtest"
	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/executor"
	"github.com/sanekmihailow/proberotator/pkg/history"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

// TestRun_EndToEnd runs the real run command with both issuers: a blackbox stub reports 2 days
// left, the certificate is issued by pebble over dns-01 (lego exec provider writing to
// challtestsrv) and installed with nginx integration over ssh with sudo. lego-cli needs the
// lego binary from PROBEROTATOR_TEST_LEGO or PATH and is skipped without it.
func TestRun_EndToEnd(t *testing.T) {
	pebble := pebbletest.Start(t)
	srv := sshtest.Start(t)

	t.Setenv("EXEC_PATH", pebble.ExecScript)
	t.Setenv("LEGO_CA_CERTIFICATES", pebble.CACert)
	t.Setenv("EXEC_SEQUENCE_INTERVAL", "1") // exec provider pauses 60s between domains by default

	// the probe keeps seeing the old certificate, it expires before any pebble certificate (6 or 90 days)
	expiry := time.Now().AddDate(0, 0, 2).Unix()
	bb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "probe_success 1\nprobe_ssl_earliest_cert_expiry %d\n", expiry)
	}))
	defer bb.Close()

	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yml")
	require.NoError(t, os.WriteFile(cfg, []byte(fmt.Sprintf(`
probe:
  blackbox: {url: %q, module: tls_expiry}
acme: {email: admin@example.com, directory: %q}
dns: {default_provider: exec, disable_propagation_check: true}
certificates:
  - name: example
    domains: [example.test, "*.example.test"]
    probe_targets: ["example.test:443"]
    targets:
      - host: %q
        user: %s
        key_file: %s
        known_hosts: %s
        integration: nginx
        nginx:
          cert_path: /etc/nginx/ssl/example.crt
          key_path: /etc/nginx/ssl/example.key
          owner: root
          sudo: true
          test_cmd: test -s /etc/nginx/ssl/example.crt
          reload_cmd: touch /tmp/reloaded
`, bb.URL, pebble.Directory, srv.Addr, srv.User, srv.KeyFile, srv.KnownHosts)), 0o600))

	legoBin := os.Getenv("PROBEROTATOR_TEST_LEGO")
	if legoBin == "" {
		legoBin, _ = exec.LookPath("lego")
	}

	for _, issuer := range []string{issuerLib, issuerCLI} {
		t.Run(issuer, func(t *testing.T) {
			if issuer == issuerCLI && legoBin == "" {
				t.Skip("no lego binary, set PROBEROTATOR_TEST_LEGO")
			}
			st := filepath.Join(t.TempDir(), "st")
			c := runCmd{configOpts: configOpts{Config: cfg, RenewBeforeDays: 30}, storageOpts: storageOpts{Storage: st},
				issuerOpts: issuerOpts{Issuer: issuer, Lego: legoBin}}
			runTwice(t, c, st, srv)
		})
	}
}

// runTwice checks the first run issues and deploys, and the second one, still seeing the old
// certificate in the probe, redeploys the stored certificate instead of issuing again.
func runTwice(t *testing.T, c runCmd, storage string, srv sshtest.Server) {
	t.Helper()
	require.NoError(t, c.run(t.Context()))
	st, err := store.New(storage)
	require.NoError(t, err)
	issued, meta, err := st.Load("example")
	require.NoError(t, err)
	assert.Empty(t, meta.Pending, "deployed everywhere")
	assert.Equal(t, issued.Fingerprint, remoteFingerprint(t, srv))

	// the stub still reports 2 days: the stored certificate is redeployed, not reissued
	require.NoError(t, c.run(t.Context()))
	again, metaAgain, err := st.Load("example")
	require.NoError(t, err)
	assert.Equal(t, issued.Fingerprint, again.Fingerprint, "no second issue")
	assert.Equal(t, meta.IssuedAt, metaAgain.IssuedAt)
	assert.Equal(t, issued.Fingerprint, remoteFingerprint(t, srv))

	events, err := history.New(storage).Read(history.Filter{})
	require.NoError(t, err)
	got := make([]string, 0, len(events))
	for _, e := range events {
		got = append(got, e.Action+":"+e.Target)
	}
	assert.Equal(t, []string{"issued:", "deployed:" + srv.Addr, "redeployed:"}, got,
		"the host already has the certificate on the second run, nothing more is recorded")
	assert.Equal(t, issued.Fingerprint, events[0].Fingerprint)
}

func remoteFingerprint(t *testing.T, srv sshtest.Server) string {
	t.Helper()
	r, err := executor.Connect(t.Context(), executor.RemoteParams{Host: srv.Addr, User: srv.User, KeyFile: srv.KeyFile,
		KnownHosts: srv.KnownHosts})
	require.NoError(t, err)
	defer r.Close()
	cert, err := r.Run(t.Context(), "sudo -n cat /etc/nginx/ssl/example.crt")
	require.NoError(t, err)
	fp, err := bundle.Fingerprint([]byte(cert))
	require.NoError(t, err)
	return fp
}
