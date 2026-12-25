package integration

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/executor"
)

func TestNewHAProxy(t *testing.T) {
	h, err := NewHAProxy(HAProxyOptions{PemPath: "/etc/haproxy/certs/site.pem"})
	require.NoError(t, err)
	assert.Equal(t, "haproxy -c -f /etc/haproxy/haproxy.cfg", h.opts.TestCmd)
	assert.Equal(t, "systemctl reload haproxy", h.opts.ReloadCmd)

	h, err = NewHAProxy(HAProxyOptions{PemPath: "/etc/haproxy/site.pem", TestCmd: "-", ReloadCmd: "docker kill -s HUP haproxy"})
	require.NoError(t, err)
	assert.Empty(t, h.opts.TestCmd)
	assert.Equal(t, "docker kill -s HUP haproxy", h.opts.ReloadCmd)

	_, err = NewHAProxy(HAProxyOptions{PemPath: "site.pem"})
	require.ErrorContains(t, err, "pem_path must be an absolute path")

	require.NoError(t, Config{Type: "haproxy", HAProxy: &HAProxyOptions{PemPath: "/a.pem"}}.Validate())
	require.ErrorContains(t, Config{Type: "haproxy", Nginx: &FileOptions{CertPath: "/a", KeyPath: "/b"}}.Validate(),
		"missing haproxy options")
}

func TestHAProxy_Deploy(t *testing.T) {
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "certs", "site.pem")
	h, err := NewHAProxy(HAProxyOptions{PemPath: pemPath, TestCmd: "true", ReloadCmd: "-"})
	require.NoError(t, err)

	b := chainBundle(t, false)
	changed, err := h.Deploy(t.Context(), executor.Local{}, b)
	require.NoError(t, err)
	assert.True(t, changed)

	data, err := os.ReadFile(pemPath) //nolint:gosec // test path
	require.NoError(t, err)
	assert.True(t, bytes.HasPrefix(data, b.Cert), "full chain first")
	assert.True(t, bytes.HasSuffix(data, b.Key), "private key last")
	st, err := os.Stat(pemPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "the file holds the private key")
	assert.NoFileExists(t, filepath.Join(dir, "certs", "site.pem.key"), "nothing but the combined file")

	changed, err = h.Deploy(t.Context(), executor.Local{}, b)
	require.NoError(t, err)
	assert.False(t, changed, "same certificate in the combined file")

	failing, err := NewHAProxy(HAProxyOptions{PemPath: pemPath, TestCmd: "false", ReloadCmd: "-"})
	require.NoError(t, err)
	_, err = failing.Deploy(t.Context(), executor.Local{}, chainBundle(t, false))
	require.ErrorContains(t, err, "haproxy config test failed, rolled back")
	after, err := os.ReadFile(pemPath) //nolint:gosec // test path
	require.NoError(t, err)
	assert.Equal(t, data, after, "previous file restored")
}

func TestHAProxy_KeyMode(t *testing.T) {
	pemPath := filepath.Join(t.TempDir(), "site.pem")
	h, err := NewHAProxy(HAProxyOptions{PemPath: pemPath, KeyMode: "0640", TestCmd: "-", ReloadCmd: "-"})
	require.NoError(t, err)
	b := chainBundle(t, false)
	_, err = h.Deploy(t.Context(), executor.Local{}, b)
	require.NoError(t, err)
	assertFile(t, pemPath, combinedPEM(b), 0o640)

	_, err = NewHAProxy(HAProxyOptions{PemPath: pemPath, KeyMode: "rw"})
	require.ErrorContains(t, err, `haproxy: key_mode "rw"`)
}

func TestCombinedPEM_NoTrailingNewline(t *testing.T) {
	b := bundle.Bundle{Cert: []byte("CERT"), Key: []byte("KEY\n")}
	assert.Equal(t, "CERT\nKEY\n", string(combinedPEM(b)))
}

// TestHAProxy_ConfigCheck feeds the combined file to the real haproxy config check.
func TestHAProxy_ConfigCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("container test")
	}
	ctx := t.Context()
	hap, err := testcontainers.Run(ctx, "haproxy:lts-alpine", testcontainers.WithEntrypoint("sleep", "infinity"))
	testcontainers.CleanupContainer(t, hap)
	require.NoError(t, err)

	cfg := []byte("defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n" +
		"frontend fe\n  bind :8443 ssl crt /tmp/site.pem\n  default_backend be\nbackend be\n  server s1 127.0.0.1:8080\n")
	require.NoError(t, hap.CopyToContainer(ctx, cfg, "/tmp/haproxy.cfg", 0o644))
	check := func() (int, string) {
		code, r, err := hap.Exec(ctx, []string{"haproxy", "-c", "-f", "/tmp/haproxy.cfg"}, tcexec.Multiplexed())
		require.NoError(t, err)
		out, err := io.ReadAll(r)
		require.NoError(t, err)
		return code, string(out)
	}

	b := chainBundle(t, false)
	require.NoError(t, hap.CopyToContainer(ctx, combinedPEM(b), "/tmp/site.pem", 0o644))
	code, out := check()
	assert.Equal(t, 0, code, "haproxy -c must accept the combined file: %s", out)

	require.NoError(t, hap.CopyToContainer(ctx, b.Cert, "/tmp/site.pem", 0o644))
	code, out = check()
	assert.NotEqual(t, 0, code, "a pem without the key must be rejected: %s", out)
}
