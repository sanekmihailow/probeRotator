package integration

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	log "github.com/go-pkgz/lgr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/executor"
	"github.com/sanekmihailow/proberotator/pkg/integration/mocks"
)

func TestFiles_Deploy(t *testing.T) {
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
			mk := func(testCmd string) *Files {
				n, err := NewNginx(FileOptions{CertPath: certPath, KeyPath: keyPath, TestCmd: testCmd,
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

func TestFiles_DeployRetriesFailedReload(t *testing.T) {
	tbl := []struct {
		name string
		mk   func(t *testing.T, dir, testCmd, reloadCmd string) *Files
	}{
		{name: "nginx", mk: func(t *testing.T, dir, testCmd, reloadCmd string) *Files {
			f, err := NewNginx(FileOptions{CertPath: dir + "/a.crt", KeyPath: dir + "/a.key", TestCmd: testCmd, ReloadCmd: reloadCmd})
			require.NoError(t, err)
			return f
		}},
		{name: "haproxy", mk: func(t *testing.T, dir, testCmd, reloadCmd string) *Files {
			f, err := NewHAProxy(HAProxyOptions{PemPath: dir + "/a.crt", TestCmd: testCmd, ReloadCmd: reloadCmd})
			require.NoError(t, err)
			return f
		}},
		{name: "tomcat keystore", mk: func(t *testing.T, dir, testCmd, reloadCmd string) *Files {
			t.Setenv("TEST_KEYSTORE_PASSWORD", "changeit")
			f, err := NewTomcat(TomcatOptions{FileOptions: FileOptions{TestCmd: testCmd, ReloadCmd: reloadCmd},
				KeystorePath: dir + "/a.crt", KeystorePasswordEnv: "TEST_KEYSTORE_PASSWORD"})
			require.NoError(t, err)
			return f
		}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			dir, b := t.TempDir(), testBundle(t)
			marker, reloaded := dir+"/.a.crt.reload-pending", dir+"/reloaded"

			changed, err := tt.mk(t, dir, "true", "false").Deploy(t.Context(), executor.Local{}, b)
			require.ErrorContains(t, err, "failed to reload")
			assert.False(t, changed)
			assert.FileExists(t, marker)

			_, err = tt.mk(t, dir, "true", "false").Deploy(t.Context(), executor.Local{}, b)
			require.ErrorContains(t, err, "failed to reload", "the error must not disappear while the reload fails")

			_, err = tt.mk(t, dir, "false", "touch "+reloaded).Deploy(t.Context(), executor.Local{}, b)
			require.ErrorContains(t, err, "reload is still pending")
			assert.NoFileExists(t, reloaded, "no reload with a broken config")
			assert.FileExists(t, marker)

			changed, err = tt.mk(t, dir, "true", "touch "+reloaded).Deploy(t.Context(), executor.Local{}, b)
			require.NoError(t, err)
			assert.True(t, changed)
			assert.FileExists(t, reloaded)
			assert.NoFileExists(t, marker)

			changed, err = tt.mk(t, dir, "true", "false").Deploy(t.Context(), executor.Local{}, b)
			require.NoError(t, err, "nothing is pending, no reload")
			assert.False(t, changed)
		})
	}
}

func TestFiles_DeployRollbackClearsMarker(t *testing.T) {
	dir := t.TempDir()
	n, err := NewNginx(FileOptions{CertPath: dir + "/a.crt", KeyPath: dir + "/a.key", TestCmd: "false", ReloadCmd: "true"})
	require.NoError(t, err)
	_, err = n.Deploy(t.Context(), executor.Local{}, testBundle(t))
	require.ErrorContains(t, err, "rolled back")
	assert.NoFileExists(t, dir+"/.a.crt.reload-pending")
}

func TestFiles_DeployKeepsBackup(t *testing.T) {
	dir := t.TempDir()
	n, err := NewNginx(FileOptions{CertPath: dir + "/a.crt", KeyPath: dir + "/a.key", TestCmd: "true", ReloadCmd: "true"})
	require.NoError(t, err)
	oldB, newB := testBundle(t), testBundle(t)

	_, err = n.Deploy(t.Context(), executor.Local{}, oldB)
	require.NoError(t, err)
	_, err = n.Deploy(t.Context(), executor.Local{}, newB)
	require.NoError(t, err)
	assertFile(t, dir+"/a.crt.bak", oldB.Cert, 0o644)
	assertFile(t, dir+"/a.key.bak", oldB.Key, 0o600)
}

func TestFiles_DeployWithSudoAndOwner(t *testing.T) {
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
	n, err := NewNginx(FileOptions{CertPath: "/etc/nginx/ssl/a.crt", KeyPath: "/etc/nginx/ssl/a.key",
		Owner: "root:www-data", CertMode: "0444", KeyMode: "0640", Sudo: true})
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
		"sudo -n sh -c 'install -D -m 0444 -o root -g www-data /tmp/proberotator.abc/cert.pem /etc/nginx/ssl/a.crt.new'",
		"sudo -n sh -c 'install -D -m 0640 -o root -g www-data /tmp/proberotator.abc/key.pem /etc/nginx/ssl/a.key.new'",
		"sudo -n sh -c 'touch /etc/nginx/ssl/.a.crt.reload-pending'",
		`sudo -n sh -c 'if [ -f /etc/nginx/ssl/a.crt ]; then cp -p /etc/nginx/ssl/a.crt /etc/nginx/ssl/a.crt.bak && echo backup; fi'`,
		`sudo -n sh -c 'if [ -f /etc/nginx/ssl/a.key ]; then cp -p /etc/nginx/ssl/a.key /etc/nginx/ssl/a.key.bak && echo backup; fi'`,
		"sudo -n sh -c 'mv -f /etc/nginx/ssl/a.crt.new /etc/nginx/ssl/a.crt'",
		"sudo -n sh -c 'mv -f /etc/nginx/ssl/a.key.new /etc/nginx/ssl/a.key'",
		"sudo -n sh -c 'nginx -t'",
		"sudo -n sh -c 'systemctl reload nginx'",
		"sudo -n sh -c 'rm -f /etc/nginx/ssl/.a.crt.reload-pending'",
		"rm -rf /tmp/proberotator.abc",
	}, cmds)

	require.Len(t, ex.WriteFileCalls(), 2)
	for _, c := range ex.WriteFileCalls() {
		assert.Equal(t, os.FileMode(0o600), c.Mode, "staged files must be private, %s", c.Path)
	}
}

func TestNewFiles_Defaults(t *testing.T) {
	paths := FileOptions{CertPath: "/a.crt", KeyPath: "/a.key"}
	tbl := []struct {
		kind       string
		opts       FileOptions
		wantTest   string
		wantReload string
	}{
		{kind: "nginx", opts: paths, wantTest: "nginx -t", wantReload: "systemctl reload nginx"},
		{kind: "apache", opts: paths, wantTest: "apachectl configtest", wantReload: "systemctl reload apache2"},
		{kind: "caddy", opts: paths, wantReload: "systemctl reload caddy"},
		{kind: "traefik", opts: paths},
		{kind: "nginx", opts: FileOptions{CertPath: "/a.crt", KeyPath: "/a.key", TestCmd: "-", ReloadCmd: "nginx -s reload"},
			wantReload: "nginx -s reload"},
		{kind: "apache", opts: FileOptions{CertPath: "/a.crt", KeyPath: "/a.key", ReloadCmd: "systemctl reload httpd"},
			wantTest: "apachectl configtest", wantReload: "systemctl reload httpd"},
	}
	for _, tt := range tbl {
		t.Run(tt.kind+" "+tt.wantReload, func(t *testing.T) {
			f, err := newFiles(tt.kind, tt.opts)
			require.NoError(t, err)
			assert.Equal(t, tt.wantTest, f.opts.TestCmd)
			assert.Equal(t, tt.wantReload, f.opts.ReloadCmd)
		})
	}
}

func TestNewFiles_Errors(t *testing.T) {
	tbl := []struct {
		name    string
		opts    FileOptions
		wantErr string
	}{
		{name: "relative cert path", opts: FileOptions{CertPath: "a.crt", KeyPath: "/a.key"}, wantErr: "must be absolute"},
		{name: "relative chain path", opts: FileOptions{CertPath: "/a.crt", KeyPath: "/a.key", ChainPath: "c.pem"}, wantErr: "chain_path"},
		{name: "same paths", opts: FileOptions{CertPath: "/a.pem", KeyPath: "/a.pem"}, wantErr: "must differ"},
		{name: "chain is the cert", opts: FileOptions{CertPath: "/a.crt", KeyPath: "/a.key", ChainPath: "/a.crt"}, wantErr: "must differ"},
		{name: "symbolic mode", opts: FileOptions{CertPath: "/a.crt", KeyPath: "/a.key", CertMode: "rw-r--r--"}, wantErr: `cert_mode "rw-r--r--"`},
		{name: "not octal", opts: FileOptions{CertPath: "/a.crt", KeyPath: "/a.key", KeyMode: "0999"}, wantErr: `key_mode "0999"`},
		{name: "short mode", opts: FileOptions{CertPath: "/a.crt", KeyPath: "/a.key", KeyMode: "64"}, wantErr: `key_mode "64"`},
		{name: "long mode", opts: FileOptions{CertPath: "/a.crt", KeyPath: "/a.key", KeyMode: "06400"}, wantErr: `key_mode "06400"`},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewNginx(tt.opts)
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestFiles_DeployWithChainAndNoCommands(t *testing.T) {
	dir := t.TempDir()
	f, err := newFiles("traefik", FileOptions{CertPath: dir + "/a.crt", KeyPath: dir + "/a.key", ChainPath: dir + "/chain.pem"})
	require.NoError(t, err)
	cert, key, err := bundle.SelfSigned([]string{"example.com"}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	issuer, _, err := bundle.SelfSigned([]string{"issuer"}, time.Now().Add(time.Hour))
	require.NoError(t, err)
	b, err := bundle.New("example", []string{"example.com"}, cert, key, issuer)
	require.NoError(t, err)

	changed, err := f.Deploy(t.Context(), executor.Local{}, b)
	require.NoError(t, err)
	assert.True(t, changed)
	assertFile(t, dir+"/a.crt", b.Cert, 0o644)
	assertFile(t, dir+"/chain.pem", issuer, 0o644)
}

func TestFiles_DeployModes(t *testing.T) {
	tbl := []struct {
		name, certMode, keyMode string
		wantCert, wantKey       os.FileMode
		wantWarn                bool
	}{
		{name: "defaults", wantCert: 0o644, wantKey: 0o600},
		{name: "key for a group", certMode: "0640", keyMode: "640", wantCert: 0o640, wantKey: 0o640},
		{name: "key for everyone", keyMode: "0644", wantCert: 0o644, wantKey: 0o644, wantWarn: true},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			log.Setup(log.Out(&logs), log.Err(&logs))
			t.Cleanup(func() { log.Setup() })
			dir := t.TempDir()
			f, err := newFiles("traefik", FileOptions{CertPath: dir + "/a.crt", KeyPath: dir + "/a.key", ChainPath: dir + "/chain.pem",
				CertMode: tt.certMode, KeyMode: tt.keyMode})
			require.NoError(t, err)
			b := chainBundle(t, true)
			_, err = f.Deploy(t.Context(), executor.Local{}, b)
			require.NoError(t, err)
			assertFile(t, dir+"/a.crt", b.Cert, tt.wantCert)
			assertFile(t, dir+"/chain.pem", b.Issuer, tt.wantCert)
			assertFile(t, dir+"/a.key", b.Key, tt.wantKey)
			assert.Equal(t, tt.wantWarn, strings.Contains(logs.String(), "lets every user on the host access the private key"))
		})
	}
}

func TestNewDocker(t *testing.T) {
	paths := FileOptions{CertPath: "/srv/certs/a.crt", KeyPath: "/srv/certs/a.key"}
	d, err := NewDocker(DockerOptions{FileOptions: paths, Container: "web"})
	require.NoError(t, err)
	assert.Equal(t, "docker restart web", d.opts.ReloadCmd)
	assert.Empty(t, d.opts.TestCmd)

	paths.ReloadCmd = "docker exec web nginx -s reload"
	d, err = NewDocker(DockerOptions{FileOptions: paths})
	require.NoError(t, err)
	assert.Equal(t, "docker exec web nginx -s reload", d.opts.ReloadCmd)

	_, err = NewDocker(DockerOptions{FileOptions: FileOptions{CertPath: "/a.crt", KeyPath: "/a.key"}})
	require.ErrorContains(t, err, "container or reload_cmd is required")
}

func TestNew(t *testing.T) {
	paths := &FileOptions{CertPath: "/a.crt", KeyPath: "/a.key"}
	tbl := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{name: "nginx", cfg: Config{Type: "nginx", Nginx: paths}},
		{name: "apache", cfg: Config{Type: "apache", Apache: paths}},
		{name: "caddy", cfg: Config{Type: "caddy", Caddy: paths}},
		{name: "traefik", cfg: Config{Type: "traefik", Traefik: paths}},
		{name: "tomcat", cfg: Config{Type: "tomcat", Tomcat: &TomcatOptions{FileOptions: *paths}}},
		{name: "docker", cfg: Config{Type: "docker", Docker: &DockerOptions{FileOptions: *paths, Container: "web"}}},
		{name: "kubernetes", cfg: Config{Type: "kubernetes", Kubernetes: &KubernetesOptions{Secret: "web-tls"}}},
		{name: "nginx without options", cfg: Config{Type: "nginx"}, wantErr: "integration nginx: missing nginx options"},
		{name: "options of another integration", cfg: Config{Type: "nginx", Nginx: paths, Apache: paths},
			wantErr: "integration nginx: unexpected apache options"},
		{name: "not set", cfg: Config{}, wantErr: "not set"},
		{name: "unsupported", cfg: Config{Type: "iis"}, wantErr: `unsupported integration "iis", supported: apache, caddy`},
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
