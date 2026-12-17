package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/metrics"
	"github.com/sanekmihailow/proberotator/pkg/rotator"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

func TestDaemonCmd(t *testing.T) {
	t.Setenv("SELECTEL_API_TOKEN", "token")
	expiry := time.Now().AddDate(0, 0, 60).Unix()
	bb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "probe_success 1\nprobe_ssl_earliest_cert_expiry %d\n", expiry)
	}))
	defer bb.Close()

	dir := t.TempDir()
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
    targets: [{host: web1, user: deploy, integration: nginx, nginx: {cert_path: /a.crt, key_path: /a.key}}]
`), 0o600))

	addr := freeAddr(t)
	c := daemonCmd{configOpts: configOpts{Config: cfg, RenewBeforeDays: 30}, storageOpts: storageOpts{Storage: filepath.Join(dir, "st")},
		issuerOpts: issuerOpts{Issuer: issuerLib}, Interval: time.Hour, Listen: addr}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- c.run(ctx) }()

	var body string
	require.Eventually(t, func() bool {
		resp, err := http.Get("http://" + addr + "/metrics") //nolint:noctx // test
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		body = string(data)
		return strings.Contains(body, "proberotator_cycles_total 1")
	}, 10*time.Second, 50*time.Millisecond)
	assert.Contains(t, body, `proberotator_cert_days_left{name="example"} 59`)
	assert.Contains(t, body, `proberotator_cert_ok{name="example"} 1`)
	assert.Contains(t, body, "proberotator_last_cycle_success 1")

	t.Run("run is refused while the daemon holds the storage", func(t *testing.T) {
		rc := runCmd{configOpts: c.configOpts, storageOpts: c.storageOpts, issuerOpts: c.issuerOpts}
		require.ErrorIs(t, rc.run(t.Context()), store.ErrLocked)
	})

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not stop")
	}
}

func TestDaemonCmd_Errors(t *testing.T) {
	c := daemonCmd{Interval: time.Second}
	require.ErrorContains(t, c.run(t.Context()), "interval 1s is too short")
}

func TestRecordCycle(t *testing.T) {
	reg := metrics.New()
	reg.Describe("proberotator_issues_total", "counter", "issues")
	results := []rotator.Result{
		{Name: "ok", Probed: true, DaysLeft: 60, Threshold: 30, Action: rotator.ActionNone},
		{Name: "issued", Probed: true, DaysLeft: 3, Threshold: 30, Action: rotator.ActionIssued, Deployed: []string{"a"},
			Failed: []string{"b"}, Err: errors.New("deploy to b")},
		{Name: "failed", Probed: true, DaysLeft: 3, Threshold: 30, Action: rotator.ActionFailed, Err: errors.New("lego")},
		{Name: "down", Threshold: 30, Action: rotator.ActionNone, Err: errors.New("probe down")},
	}
	recordCycle(reg, results, errors.New("some failed"), time.Unix(1765890000, 0))

	var sb strings.Builder
	_, err := reg.WriteTo(&sb)
	require.NoError(t, err)
	out := sb.String()
	for _, want := range []string{
		`proberotator_cert_days_left{name="ok"} 60`, `proberotator_cert_days_left{name="issued"} 3`,
		`proberotator_cert_ok{name="ok"} 1`, `proberotator_cert_ok{name="down"} 0`,
		`proberotator_cert_pending_targets{name="issued"} 1`,
		`proberotator_issues_total{name="issued",result="success"} 1`, `proberotator_issues_total{name="failed",result="failure"} 1`,
		`proberotator_deploys_total{name="issued",result="success"} 1`, `proberotator_deploys_total{name="issued",result="failure"} 1`,
		"proberotator_last_cycle_success 0", "proberotator_last_cycle_timestamp_seconds 1.76589e+09",
	} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, out, `proberotator_cert_days_left{name="down"}`, "no days left without a probe answer")
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}
