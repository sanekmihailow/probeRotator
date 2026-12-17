package acme

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/internal/pebbletest"
	"github.com/sanekmihailow/proberotator/pkg/acme/mocks"
	"github.com/sanekmihailow/proberotator/pkg/bundle"
)

const selectelHelp = `Configuration for Selectel.
Code:   'selectel'

Credentials:
  - "SELECTEL_API_TOKEN":  API token

Additional Configuration:
  - "SELECTEL_TTL":  The TTL of the TXT record (Default: 60)
`

const cloudflareHelp = `Credentials:
  - "CF_API_EMAIL":               Account email
  - "CF_API_KEY":                 API key
  - "CF_DNS_API_TOKEN":           API token with DNS:Edit permission (since v3.1.0)
  - "CLOUDFLARE_DNS_API_TOKEN":   Alias to CF_DNS_API_TOKEN

Additional Configuration:
  - "CF_TTL":  The TTL
`

func TestCLI_Issue(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM, err := bundle.SelfSigned([]string{"*.example.com", "example.com"}, time.Now().AddDate(0, 0, 90))
	require.NoError(t, err)

	var gotArgs []string
	cmd := &mocks.CommanderMock{RunFunc: func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
		assert.Equal(t, "/usr/local/bin/lego", name)
		gotArgs = args
		base := filepath.Join(dir, "certificates", "example") // named after --cert.name
		require.NoError(t, os.MkdirAll(filepath.Dir(base), 0o700))
		require.NoError(t, os.WriteFile(base+".crt", certPEM, 0o600))
		require.NoError(t, os.WriteFile(base+".key", keyPEM, 0o600))
		require.NoError(t, os.WriteFile(base+".issuer.crt", certPEM, 0o600))
		return []byte("lego log"), nil
	}}
	c := CLI{Binary: "/usr/local/bin/lego", Path: dir, Email: "a@b.c", Directory: "https://ca/dir", KeyType: "ec384",
		Resolvers: []string{"1.1.1.1:53"}, DisablePropagationCheck: true, Commander: cmd}

	b, err := c.Issue(t.Context(), Request{Name: "example", Domains: []string{"*.example.com", "example.com"}, Provider: "selectel"})
	require.NoError(t, err)
	assert.Equal(t, []string{"run", "--path", dir, "--email", "a@b.c", "--accept-tos", "--server", "https://ca/dir",
		"--key-type", "EC384", "--cert.name", "example", "--dns", "selectel", "--renew-force", "--no-random-sleep",
		"--force-cert-domains", "--dns.resolvers", "1.1.1.1:53", "--dns.propagation.wait", "1s",
		"--domains", "*.example.com", "--domains", "example.com"}, gotArgs)
	assert.Equal(t, "example", b.Name)
	assert.Equal(t, []string{"*.example.com", "example.com"}, b.Domains)
	assert.Equal(t, keyPEM, b.Key)
	assert.NotEmpty(t, b.Issuer)
}

func TestCLI_IssueDebug(t *testing.T) {
	var gotArgs []string
	cmd := &mocks.CommanderMock{RunFunc: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
		gotArgs = args
		return nil, errors.New("stop here")
	}}
	c := CLI{Path: t.TempDir(), Email: "a@b.c", Directory: "https://ca/dir", KeyType: "ec256", Debug: true, Commander: cmd}
	_, _ = c.Issue(t.Context(), Request{Name: "example", Domains: []string{"example.com"}, Provider: "selectelv2"})
	require.GreaterOrEqual(t, len(gotArgs), 3)
	assert.Equal(t, []string{"--log.level", "debug", "run"}, gotArgs[:3], "the global log level goes before the command")
}

func TestCLI_IssueErrors(t *testing.T) {
	tbl := []struct {
		name    string
		runErr  error
		out     string
		domains []string
		wantErr string
	}{
		{name: "lego fails", runErr: errors.New("exit status 1"), out: "line1\nline2\nacme: error: 429 rate limited",
			domains: []string{"example.com"}, wantErr: "lego failed for example: exit status 1: line1 | line2 | acme: error: 429"},
		{name: "lego wrote nothing", domains: []string{"example.com"}, wantErr: "failed to read certificate written by lego"},
		{name: "no domains", wantErr: "no domains to issue"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			cmd := &mocks.CommanderMock{RunFunc: func(context.Context, []string, string, ...string) ([]byte, error) {
				return []byte(tt.out), tt.runErr
			}}
			c := CLI{Path: t.TempDir(), Commander: cmd}
			_, err := c.Issue(t.Context(), Request{Name: "example", Domains: tt.domains, Provider: "selectel"})
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestCLI_CheckProvider(t *testing.T) {
	for _, env := range []string{"SELECTEL_API_TOKEN", "CF_API_EMAIL", "CF_API_KEY", "CF_DNS_API_TOKEN", "CLOUDFLARE_DNS_API_TOKEN"} {
		t.Setenv(env, "")
	}
	tbl := []struct {
		name, provider, help string
		env                  map[string]string
		runErr               error
		wantErr              string
	}{
		{name: "unknown provider", provider: "nope", help: `"nope" is not yet supported`, runErr: errors.New("exit status 1"),
			wantErr: `dns provider "nope" is not supported by lego: "nope" is not yet supported`},
		{name: "credentials missing", provider: "selectel", help: selectelHelp,
			wantErr: "dns provider selectel: none of its credentials is set: SELECTEL_API_TOKEN"},
		{name: "credentials set", provider: "selectel", help: selectelHelp, env: map[string]string{"SELECTEL_API_TOKEN": "t"}},
		{name: "one of alternatives is enough", provider: "cloudflare", help: cloudflareHelp,
			env: map[string]string{"CLOUDFLARE_DNS_API_TOKEN": "t"}},
		{name: "additional configuration is not a credential", provider: "cloudflare", help: cloudflareHelp,
			env: map[string]string{"CF_TTL": "120"}, wantErr: "none of its credentials is set: CF_API_EMAIL, CF_API_KEY"},
		{name: "provider without credentials", provider: "exec", help: "Configuration for External program.\nCode: 'exec'\n"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			cmd := &mocks.CommanderMock{RunFunc: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
				assert.Equal(t, []string{"dnshelp", "--code", tt.provider}, args)
				return []byte(tt.help), tt.runErr
			}}
			err := (&CLI{Commander: cmd}).CheckProvider(t.Context(), tt.provider, nil)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}

}

func TestCLI_CheckVersion(t *testing.T) {
	tbl := []struct {
		name, out string
		runErr    error
		wantErr   string
	}{
		{name: "v5", out: "lego version 5.10.3 linux/amd64\n"},
		{name: "v6", out: "lego version 6.0.0 linux/amd64\n"},
		{name: "v4 is too old", out: "lego version 4.35.2 linux/amd64\n", wantErr: "lego 4.35.2 is too old, v5 or newer is required"},
		{name: "unparsable", out: "something else", wantErr: "can't parse lego version"},
		{name: "fails", out: "boom", runErr: errors.New("exit status 2"), wantErr: "failed to get lego version"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			cmd := &mocks.CommanderMock{RunFunc: func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
				assert.Equal(t, []string{"--version"}, args)
				return []byte(tt.out), tt.runErr
			}}
			err := (&CLI{Commander: cmd}).CheckVersion(t.Context())
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}

	t.Run("binary not found", func(t *testing.T) {
		err := (&CLI{Binary: "/nonexistent/lego"}).CheckVersion(t.Context())
		require.ErrorContains(t, err, `lego binary "/nonexistent/lego" not found`)
	})
}

// TestCLI_IssueWithPebble runs the real lego binary against pebble. The binary is taken from
// PROBEROTATOR_TEST_LEGO or PATH, the test is skipped when there is none.
func TestCLI_IssueWithPebble(t *testing.T) {
	bin := os.Getenv("PROBEROTATOR_TEST_LEGO")
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("lego"); err != nil {
			t.Skip("no lego binary, set PROBEROTATOR_TEST_LEGO")
		}
	}
	pebble := pebbletest.Start(t)
	t.Setenv("EXEC_PATH", pebble.ExecScript)
	t.Setenv("EXEC_SEQUENCE_INTERVAL", "1")
	t.Setenv("LEGO_CA_CERTIFICATES", pebble.CACert)

	c := CLI{Binary: bin, Path: t.TempDir(), Email: "admin@example.com", Directory: pebble.Directory, KeyType: "ec256",
		DisablePropagationCheck: true, Debug: true}
	require.NoError(t, c.CheckVersion(t.Context()))
	require.NoError(t, c.CheckProvider(t.Context(), "exec", nil))

	b, err := c.Issue(t.Context(), Request{Name: "example", Domains: []string{"*.example.test", "example.test"}, Provider: "exec"})
	require.NoError(t, err)
	assert.True(t, b.NotAfter.After(time.Now().Add(24*time.Hour)), "not after %v", b.NotAfter)
	leaf, err := bundle.Leaf(b.Cert)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"*.example.test", "example.test"}, leaf.DNSNames)
	assert.FileExists(t, filepath.Join(c.Path, "certificates", "example.crt"))

	again, err := c.Issue(t.Context(), Request{Name: "example", Domains: []string{"*.example.test", "example.test"}, Provider: "exec"})
	require.NoError(t, err, "second run reuses lego's account and is forced although the certificate is fresh")
	assert.NotEqual(t, b.Fingerprint, again.Fingerprint)
}
