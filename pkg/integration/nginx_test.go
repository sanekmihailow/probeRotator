package integration

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/itvolga/proberotator/pkg/bundle"
	"github.com/itvolga/proberotator/pkg/executor"
	"github.com/itvolga/proberotator/pkg/integration/mocks"
)

func TestNginx_Deploy(t *testing.T) {
	tbl := []struct {
		name        string
		existing    bool   // a previous certificate is installed before the deploy
		sameCert    bool   // deploy the very same certificate again
		testCmd     string // nginx -t replacement
		wantChanged bool
		wantErr     string
		wantReloads int  // reloads caused by the deploy under test
		wantNew     bool // live files hold the new bundle after the deploy
		wantNoFiles bool // live files must not exist after the deploy
	}{
		{name: "fresh install", testCmd: "true", wantChanged: true, wantReloads: 1, wantNew: true},
		{name: "replace existing", existing: true, testCmd: "true", wantChanged: true, wantReloads: 1, wantNew: true},
		{name: "same cert is skipped", existing: true, sameCert: true, testCmd: "true"},
		{name: "failed test restores old", existing: true, testCmd: "echo 'emerg: bad' && false", wantErr: "emerg: bad"},
		{name: "failed test on fresh install", testCmd: "false", wantErr: "rolled back", wantNoFiles: true},
	}

	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			certPath, keyPath := filepath.Join(dir, "ssl", "a.crt"), filepath.Join(dir, "ssl", "a.key")
			reloadLog := filepath.Join(dir, "reload.log")
			mk := func(testCmd string) *Nginx {
				n, err := NewNginx(NginxOptions{CertPath: certPath, KeyPath: keyPath, TestCmd: testCmd,
					ReloadCmd: "echo reloaded >> " + executor.Quote(reloadLog)})
				require.NoError(t, err)
				return n
			}
			reloads := func() int {
				data, _ := os.ReadFile(reloadLog)
				return strings.Count(string(data), "reloaded")
			}

			oldB, newB := testBundle(t), testBundle(t)
			if tt.existing {
				_, err := mk("true").Deploy(t.Context(), executor.Local{}, oldB)
				require.NoError(t, err)
			}
			if tt.sameCert {
				newB = oldB
			}
			before := reloads()

			changed, err := mk(tt.testCmd).Deploy(t.Context(), executor.Local{}, newB)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantChanged, changed)
			assert.Equal(t, tt.wantReloads, reloads()-before)

			if tt.wantNoFiles {
				assert.NoFileExists(t, certPath)
				assert.NoFileExists(t, keyPath)
				return
			}
			want := oldB
			if tt.wantNew {
				want = newB
			}
			assertFile(t, certPath, want.Cert, 0o644)
			assertFile(t, keyPath, want.Key, 0o600)
		})
	}
}

func TestNginx_DeployKeepsBackup(t *testing.T) {
	dir := t.TempDir()
	n, err := NewNginx(NginxOptions{CertPath: dir + "/a.crt", KeyPath: dir + "/a.key", TestCmd: "true", ReloadCmd: "true"})
	require.NoError(t, err)
	oldB, newB := testBundle(t), testBundle(t)

	_, err = n.Deploy(t.Context(), executor.Local{}, oldB)
	require.NoError(t, err)
	_, err = n.Deploy(t.Context(), executor.Local{}, newB)
	require.NoError(t, err)
	assertFile(t, dir+"/a.crt.bak", oldB.Cert, 0o644)
	assertFile(t, dir+"/a.key.bak", oldB.Key, 0o600)
}

func TestNginx_DeployWithSudoAndOwner(t *testing.T) {
	ex := &mocks.ExecutorMock{
		RunFunc: func(_ context.Context, cmd string) (string, error) {
			if strings.HasPrefix(cmd, "mktemp") {
				return "/tmp/proberotator.abc\n", nil
			}
			if strings.Contains(cmd, "cat ") {
				return "", assert.AnError // nothing installed yet
			}
			return "", nil
		},
		WriteFileFunc: func(context.Context, string, []byte, os.FileMode) error { return nil },
	}
	n, err := NewNginx(NginxOptions{CertPath: "/etc/nginx/ssl/a.crt", KeyPath: "/etc/nginx/ssl/a.key",
		Owner: "root:www-data", Sudo: true})
	require.NoError(t, err)

	changed, err := n.Deploy(t.Context(), ex, testBundle(t))
	require.NoError(t, err)
	assert.True(t, changed)

	cmds := make([]string, 0, len(ex.RunCalls()))
	for _, c := range ex.RunCalls() {
		cmds = append(cmds, c.Cmd)
	}
	assert.Equal(t, []string{
		"sudo -n sh -c 'cat /etc/nginx/ssl/a.crt'",
		"mktemp -d /tmp/proberotator.XXXXXX",
		"sudo -n sh -c 'install -D -m 0644 -o root -g www-data /tmp/proberotator.abc/cert.pem /etc/nginx/ssl/a.crt.new'",
		"sudo -n sh -c 'install -D -m 0600 -o root -g www-data /tmp/proberotator.abc/key.pem /etc/nginx/ssl/a.key.new'",
		`sudo -n sh -c 'if [ -f /etc/nginx/ssl/a.crt ]; then cp -p /etc/nginx/ssl/a.crt /etc/nginx/ssl/a.crt.bak && echo backup; fi'`,
		`sudo -n sh -c 'if [ -f /etc/nginx/ssl/a.key ]; then cp -p /etc/nginx/ssl/a.key /etc/nginx/ssl/a.key.bak && echo backup; fi'`,
		"sudo -n sh -c 'mv -f /etc/nginx/ssl/a.crt.new /etc/nginx/ssl/a.crt'",
		"sudo -n sh -c 'mv -f /etc/nginx/ssl/a.key.new /etc/nginx/ssl/a.key'",
		"sudo -n sh -c 'nginx -t'",
		"sudo -n sh -c 'systemctl reload nginx'",
		"rm -rf /tmp/proberotator.abc",
	}, cmds)

	require.Len(t, ex.WriteFileCalls(), 2)
	for _, c := range ex.WriteFileCalls() {
		assert.Equal(t, os.FileMode(0o600), c.Mode, "staged files must be private, %s", c.Path)
	}
}

func TestNewNginx(t *testing.T) {
	tbl := []struct {
		name    string
		opts    NginxOptions
		wantErr bool
	}{
		{name: "relative cert path", opts: NginxOptions{CertPath: "a.crt", KeyPath: "/a.key"}, wantErr: true},
		{name: "same paths", opts: NginxOptions{CertPath: "/a.pem", KeyPath: "/a.pem"}, wantErr: true},
		{name: "valid", opts: NginxOptions{CertPath: "/a.crt", KeyPath: "/a.key"}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			n, err := NewNginx(tt.opts)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "nginx -t", n.opts.TestCmd)
			assert.Equal(t, "systemctl reload nginx", n.opts.ReloadCmd)
		})
	}
}

func TestNew(t *testing.T) {
	tbl := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{name: "nginx", cfg: Config{Type: "nginx", Nginx: &NginxOptions{CertPath: "/a.crt", KeyPath: "/a.key"}}},
		{name: "nginx without options", cfg: Config{Type: "nginx"}, wantErr: "missing nginx options"},
		{name: "not set", cfg: Config{}, wantErr: "not set"},
		{name: "unsupported", cfg: Config{Type: "apache"}, wantErr: "unsupported"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func testBundle(t *testing.T) bundle.Bundle {
	t.Helper()
	cert, key, err := bundle.SelfSigned([]string{"example.com"}, time.Now().Add(90*24*time.Hour))
	require.NoError(t, err)
	b, err := bundle.New("example", []string{"example.com"}, cert, key, nil)
	require.NoError(t, err)
	return b
}

func assertFile(t *testing.T, path string, want []byte, mode os.FileMode) {
	t.Helper()
	got, err := os.ReadFile(path) //nolint:gosec // test path
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got), path)
	st, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, mode, st.Mode().Perm(), path)
}
