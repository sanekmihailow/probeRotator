package deliver

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/internal/sshtest"
	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/deliver/mocks"
	"github.com/sanekmihailow/proberotator/pkg/executor"
	"github.com/sanekmihailow/proberotator/pkg/integration"
)

var testCert = config.Certificate{Name: "example", Domains: []string{"example.com"}}

func nginxTarget(host string) config.Target {
	return config.Target{Transport: config.TransportSSH, Host: host, User: "deploy", Config: integration.Config{Type: "nginx",
		Nginx: &integration.FileOptions{CertPath: "/etc/nginx/ssl/a.crt", KeyPath: "/etc/nginx/ssl/a.key", Sudo: true}}}
}

func TestPusher_Deploy(t *testing.T) {
	b := testBundle(t)
	tbl := []struct {
		name        string
		target      config.Target
		connectErr  error
		runErr      error
		wantErr     string
		wantConnect bool
	}{
		{name: "agent target needs no push", target: config.Target{Transport: config.TransportAgent, AgentID: "web2"}},
		{name: "connect error", target: nginxTarget("web1"), connectErr: errors.New("no route"), wantErr: "no route", wantConnect: true},
		{name: "integration error is wrapped", target: nginxTarget("web1"), runErr: errors.New("nginx: [emerg]"),
			wantErr: "nginx on web1:", wantConnect: true},
		{name: "bad integration config", target: config.Target{Transport: config.TransportSSH, Host: "web1",
			Config: integration.Config{Type: "iis"}}, wantErr: "unsupported integration"},
		{name: "ok", target: nginxTarget("web1"), wantConnect: true},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			ex := &mocks.RemoteExecutorMock{
				RunFunc: func(_ context.Context, cmd string) (string, error) {
					switch {
					case strings.HasPrefix(cmd, "mktemp"):
						return "/tmp/x\n", nil
					case strings.Contains(cmd, "cat "):
						return "", errors.New("no file")
					case strings.Contains(cmd, "nginx -t"):
						return "", tt.runErr
					}
					return "", nil
				},
				WriteFileFunc: func(context.Context, string, []byte, os.FileMode) error { return nil },
				CloseFunc:     func() error { return nil },
			}
			var connected []executor.RemoteParams
			p := Pusher{Connect: func(_ context.Context, rp executor.RemoteParams) (RemoteExecutor, error) {
				connected = append(connected, rp)
				if tt.connectErr != nil {
					return nil, tt.connectErr
				}
				return ex, nil
			}}

			_, err := p.Deploy(t.Context(), testCert, tt.target, b)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantConnect, len(connected) == 1)
			if tt.wantConnect && tt.connectErr == nil {
				assert.Len(t, ex.CloseCalls(), 1, "connection must be closed")
			}
		})
	}
}

func TestPusher_DeployPassesSSHParams(t *testing.T) {
	t.Setenv("WEB1_KEY_PASS", "secret")
	target := nginxTarget("web1:2222")
	target.KeyFile, target.KnownHosts, target.KeyPassphraseEnv = "/keys/id", "/keys/known_hosts", "WEB1_KEY_PASS"

	var got executor.RemoteParams
	p := Pusher{Connect: func(_ context.Context, rp executor.RemoteParams) (RemoteExecutor, error) {
		got = rp
		return nil, errors.New("stop here")
	}}
	_, _ = p.Deploy(t.Context(), testCert, target, testBundle(t))
	assert.Equal(t, executor.RemoteParams{Host: "web1:2222", User: "deploy", KeyFile: "/keys/id",
		KeyPassphrase: "secret", KnownHosts: "/keys/known_hosts"}, got)
}

func TestPusher_DeployOverSSH(t *testing.T) {
	srv := sshtest.Start(t)
	target := config.Target{Transport: config.TransportSSH, Host: srv.Addr, User: srv.User, KeyFile: srv.KeyFile,
		KnownHosts: srv.KnownHosts, Config: integration.Config{Type: "nginx", Nginx: &integration.FileOptions{
			CertPath: "/etc/nginx/ssl/example.crt", KeyPath: "/etc/nginx/ssl/example.key", Owner: "root:root", Sudo: true,
			TestCmd: "test -s /etc/nginx/ssl/example.crt", ReloadCmd: "touch /tmp/reloaded"}}}
	b := testBundle(t)

	changed, err := (&Pusher{}).Deploy(t.Context(), testCert, target, b)
	require.NoError(t, err)
	assert.True(t, changed)

	r, err := executor.Connect(t.Context(), executor.RemoteParams{Host: srv.Addr, User: srv.User, KeyFile: srv.KeyFile,
		KnownHosts: srv.KnownHosts})
	require.NoError(t, err)
	defer r.Close()
	out, err := r.Run(t.Context(), "sudo -n stat -c '%U %a' /etc/nginx/ssl/example.crt /etc/nginx/ssl/example.key /tmp/reloaded")
	require.NoError(t, err)
	assert.Equal(t, "root 644\nroot 600\nroot 644\n", out, "files owned by root, key private, nginx reloaded")
	cert, err := r.Run(t.Context(), "sudo -n cat /etc/nginx/ssl/example.crt")
	require.NoError(t, err)
	fp, err := bundle.Fingerprint([]byte(cert))
	require.NoError(t, err)
	assert.Equal(t, b.Fingerprint, fp)
	staged, err := r.Run(t.Context(), "ls -d /tmp/proberotator.* 2>/dev/null | wc -l")
	require.NoError(t, err)
	assert.Equal(t, "0\n", staged, "staging dir is removed")
}

func testBundle(t *testing.T) bundle.Bundle {
	t.Helper()
	cert, key, err := bundle.SelfSigned([]string{"example.com"}, time.Now().Add(90*24*time.Hour))
	require.NoError(t, err)
	b, err := bundle.New("example", []string{"example.com"}, cert, key, nil)
	require.NoError(t, err)
	return b
}
