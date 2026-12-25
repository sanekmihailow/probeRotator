package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/sanekmihailow/proberotator/internal/sshtest"
	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

const remoteTestConfig = `
templates:
  nginx: &nginx {test_cmd: "sudo -n /usr/sbin/nginx -t", reload_cmd: "sudo -n /usr/bin/systemctl reload nginx"}
probe:
  blackbox: {url: "http://127.0.0.1:1", module: tls_expiry}
acme: {email: admin@example.com}
dns: {default_provider: selectel}
certificates:
  - name: example
    domains: [example.com]
    probe_targets: ["example.com:443"]
    targets:
      - transport: agent
        agent_id: web2
        token_env: AGENT_TOKEN
        integration: nginx
        nginx: {<<: *nginx, cert_path: /etc/nginx/ssl/a.crt, key_path: /etc/nginx/ssl/a.key}
`

// TestAgentCmd_RemoteWithoutRoot runs the agent as a user with nologin and the sudoers file from
// deployments. Paths and commands come from the daemon, nginx and systemctl are stubs that log.
func TestAgentCmd_RemoteWithoutRoot(t *testing.T) {
	if testing.Short() {
		t.Skip("container test")
	}
	ctx, dir := t.Context(), t.TempDir()
	bin := filepath.Join(dir, "proberotator")
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, ".") //nolint:gosec // test path
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	out, err := build.CombinedOutput()
	require.NoError(t, err, string(out))

	apiCert, apiKey, err := bundle.SelfSigned([]string{"localhost"}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	issued := storedBundle(t, 60)
	st, err := store.New(filepath.Join(dir, "st"))
	require.NoError(t, err)
	require.NoError(t, st.Save(issued, time.Now(), nil))
	sudoers, err := os.ReadFile("../../deployments/proberotator-agent.sudoers")
	require.NoError(t, err)

	c, err := testcontainers.Run(ctx, sshtest.Image,
		testcontainers.WithEnv(map[string]string{"SUDO_ACCESS": "true", "USER_NAME": "deploy"}),
		testcontainers.WithExposedPorts("2222/tcp"),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("2222/tcp").WithStartupTimeout(2*time.Minute)))
	testcontainers.CleanupContainer(t, c)
	require.NoError(t, err)
	run := func(user, cmd string) (string, int) {
		code, r, err := c.Exec(ctx, []string{"sh", "-c", cmd}, tcexec.Multiplexed(), tcexec.WithUser(user))
		require.NoError(t, err)
		data, err := io.ReadAll(r)
		require.NoError(t, err)
		return string(data), code
	}
	root := func(cmd string) string {
		out, code := run("root", cmd)
		require.Equal(t, 0, code, "%s: %s", cmd, out)
		return out
	}

	stub := []byte("#!/bin/sh\necho \"$(basename $0) $* as $(id -un)\" >> /var/log/stub.log\n")
	for path, f := range map[string]struct {
		data []byte
		mode int64
	}{
		"/usr/sbin/nginx": {stub, 0o755}, "/usr/bin/systemctl": {stub, 0o755}, "/tmp/config.yml": {[]byte(remoteTestConfig), 0o644},
		"/tmp/api.crt": {apiCert, 0o644}, "/tmp/api.key": {apiKey, 0o600}, "/etc/sudoers.d/proberotator-agent": {sudoers, 0o440},
	} {
		require.NoError(t, c.CopyToContainer(ctx, f.data, path, f.mode), path)
	}
	require.NoError(t, c.CopyFileToContainer(ctx, bin, "/usr/local/bin/proberotator", 0o755))
	require.NoError(t, c.CopyDirToContainer(ctx, filepath.Join(dir, "st"), "/tmp/st", 0o700))
	root("visudo -cf /etc/sudoers.d/proberotator-agent")
	root("adduser -S -D -H -s /sbin/nologin proberotator && install -d -o proberotator -m 0750 /etc/nginx/ssl")
	root("AGENT_TOKEN=token-of-web2-agent SELECTEL_API_TOKEN=x nohup proberotator daemon --config /tmp/config.yml --storage /tmp/st " +
		"--issuer lego-lib --tls-cert /tmp/api.crt --tls-key /tmp/api.key >/tmp/daemon.log 2>&1 &")

	agent := "PROBEROTATOR_AGENT_TOKEN=token-of-web2-agent PROBEROTATOR_AGENT_REMOTE=true proberotator agent --once " +
		"--server https://localhost:8443 --ca-cert /tmp/api.crt"
	var last string
	if !assert.Eventually(t, func() bool {
		last, _ = run("proberotator", agent)
		_, code := run("root", "test -f /etc/nginx/ssl/a.crt")
		return code == 0
	}, 15*time.Second, 500*time.Millisecond) {
		t.Fatalf("agent: %s\ndaemon: %s", last, root("cat /tmp/daemon.log; find /tmp/st"))
	}

	fp, err := bundle.Fingerprint([]byte(root("cat /etc/nginx/ssl/a.crt")))
	require.NoError(t, err)
	assert.Equal(t, issued.Fingerprint, fp)
	assert.Equal(t, "proberotator 600", strings.TrimSpace(root("stat -c '%U %a' /etc/nginx/ssl/a.key")))
	assert.Equal(t, "nginx -t as root\nsystemctl reload nginx as root\n", root("cat /var/log/stub.log"))

	for _, cmd := range []string{"sudo -n sh -c id", "sudo -n /usr/bin/systemctl stop nginx", "sudo -n /usr/sbin/nginx -t -c /tmp/x"} {
		out, code := run("proberotator", cmd)
		assert.NotEqual(t, 0, code, "%s must be refused: %s", cmd, out)
	}
	out2, code := run("root", agent)
	assert.NotEqual(t, 0, code)
	assert.Contains(t, out2, "not as root")
}
