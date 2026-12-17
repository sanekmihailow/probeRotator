package acme

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/internal/pebbletest"
	"github.com/sanekmihailow/proberotator/pkg/acme/mocks"
)

func TestCLI_IssueWithAccountEnv(t *testing.T) {
	t.Setenv("CF_DNS_API_TOKEN", "global-token")
	t.Setenv("CF_API_KEY", "global-key")
	t.Setenv("UNRELATED_VAR", "kept")

	var runEnv []string
	cmd := &mocks.CommanderMock{RunFunc: func(_ context.Context, env []string, _ string, args ...string) ([]byte, error) {
		if args[0] == "dnshelp" {
			assert.Nil(t, env, "dnshelp runs in the plain environment")
			return []byte(cloudflareHelp), nil
		}
		runEnv = env
		return nil, errors.New("stop here")
	}}
	c := CLI{Path: t.TempDir(), Email: "a@b.c", Directory: "https://ca/dir", KeyType: "ec256", Commander: cmd}
	_, _ = c.Issue(t.Context(), Request{Name: "client", Domains: []string{"client.example.org"}, Provider: "cloudflare",
		Account: "cf-client", Env: map[string]string{"CF_DNS_API_TOKEN": "account-token"}})

	require.NotNil(t, runEnv)
	assert.Contains(t, runEnv, "CF_DNS_API_TOKEN=account-token")
	assert.NotContains(t, runEnv, "CF_DNS_API_TOKEN=global-token")
	assert.False(t, slices.ContainsFunc(runEnv, func(kv string) bool { return strings.HasPrefix(kv, "CF_API_KEY=") }),
		"a global credential of the provider must not mix with the account's")
	assert.Contains(t, runEnv, "UNRELATED_VAR=kept")
	assert.True(t, slices.ContainsFunc(runEnv, func(kv string) bool { return strings.HasPrefix(kv, "PATH=") }))

	t.Run("without an account lego inherits the environment", func(t *testing.T) {
		runEnv = []string{"marker"}
		_, _ = c.Issue(t.Context(), Request{Name: "main", Domains: []string{"example.com"}, Provider: "cloudflare"})
		assert.Nil(t, runEnv)
	})
}

func TestCLI_CheckProviderWithAccountEnv(t *testing.T) {
	t.Setenv("CF_DNS_API_TOKEN", "global-token")
	cmd := &mocks.CommanderMock{RunFunc: func(context.Context, []string, string, ...string) ([]byte, error) {
		return []byte(cloudflareHelp), nil
	}}
	c := CLI{Commander: cmd}
	require.NoError(t, c.CheckProvider(t.Context(), "cloudflare", map[string]string{"CF_DNS_API_TOKEN": "account-token"}))
	err := c.CheckProvider(t.Context(), "cloudflare", map[string]string{"CF_TTL": "120"})
	require.ErrorContains(t, err, "none of its credentials is set", "the global token doesn't count for an account")
}

func TestNewProviderWithEnv(t *testing.T) {
	t.Setenv("CF_DNS_API_TOKEN", "")
	t.Setenv("CF_ZONE_API_TOKEN", "global-zone-token")

	_, err := NewProviderWithEnv("cloudflare", map[string]string{"CF_DNS_API_TOKEN": "account-token"})
	require.NoError(t, err, "the account's token is seen while the provider is made")
	assert.Empty(t, os.Getenv("CF_DNS_API_TOKEN"), "environment restored")
	assert.Equal(t, "global-zone-token", os.Getenv("CF_ZONE_API_TOKEN"), "cleared provider vars restored")

	t.Setenv("CF_DNS_API_TOKEN", "global-token")
	_, err = NewProviderWithEnv("cloudflare", map[string]string{"CF_TTL": "120"})
	require.ErrorContains(t, err, "failed to init dns provider cloudflare", "global credentials are cleared for an account")
	assert.Equal(t, "global-token", os.Getenv("CF_DNS_API_TOKEN"))
}

// accountScripts makes a failing global exec script and two account scripts that leave a
// marker and then set the record through challtestsrv.
func accountScripts(t *testing.T, pebble pebbletest.Server) (failing, accountA, accountB, markers string) {
	t.Helper()
	dir := t.TempDir()
	failing = filepath.Join(dir, "global.sh")
	require.NoError(t, os.WriteFile(failing, []byte("#!/bin/sh\necho global credentials used >&2\nexit 1\n"), 0o700)) //nolint:gosec // test script
	write := func(name string) string {
		p := filepath.Join(dir, name+".sh")
		body := "#!/bin/sh\ntouch " + filepath.Join(dir, name+".used") + "\nexec " + pebble.ExecScript + " \"$@\"\n"
		require.NoError(t, os.WriteFile(p, []byte(body), 0o700)) //nolint:gosec // test script
		return p
	}
	return failing, write("account-a"), write("account-b"), dir
}

// TestIssueWithTwoAccounts issues with both issuers through two dns accounts, while the
// global exec provider points to a script that always fails.
func TestIssueWithTwoAccounts(t *testing.T) {
	pebble := pebbletest.Start(t)
	failing, scriptA, scriptB, markers := accountScripts(t, pebble)
	t.Setenv("EXEC_PATH", failing)
	t.Setenv("EXEC_SEQUENCE_INTERVAL", "1")
	t.Setenv("LEGO_CA_CERTIFICATES", pebble.CACert)
	envA := map[string]string{"EXEC_PATH": scriptA, "EXEC_SEQUENCE_INTERVAL": "1"}
	envB := map[string]string{"EXEC_PATH": scriptB, "EXEC_SEQUENCE_INTERVAL": "1"}

	run := func(t *testing.T, issue func(Request) error) {
		require.NoError(t, os.RemoveAll(filepath.Join(markers, "account-a.used")))
		require.NoError(t, os.RemoveAll(filepath.Join(markers, "account-b.used")))
		require.NoError(t, issue(Request{Name: "site-a", Domains: []string{"a.example.test"}, Provider: "exec", Account: "a", Env: envA}))
		assert.FileExists(t, filepath.Join(markers, "account-a.used"))
		assert.NoFileExists(t, filepath.Join(markers, "account-b.used"))
		require.NoError(t, issue(Request{Name: "site-b", Domains: []string{"b.example.test"}, Provider: "exec", Account: "b", Env: envB}))
		assert.FileExists(t, filepath.Join(markers, "account-b.used"))
		err := issue(Request{Name: "global", Domains: []string{"c.example.test"}, Provider: "exec"})
		require.Error(t, err, "without an account the failing global script is used")
	}

	t.Run("lego-lib", func(t *testing.T) {
		// lego's default http client trusts pebble's ca from LEGO_CA_CERTIFICATES
		lib := &Lib{Email: "admin@example.com", Directory: pebble.Directory, KeyType: "ec256", AccountDir: t.TempDir(),
			DisablePropagationCheck: true}
		run(t, func(req Request) error { _, err := lib.Issue(t.Context(), req); return err })
	})

	t.Run("lego-cli", func(t *testing.T) {
		bin := legoBinary(t)
		cli := &CLI{Binary: bin, Path: t.TempDir(), Email: "admin@example.com", Directory: pebble.Directory, KeyType: "ec256",
			DisablePropagationCheck: true}
		run(t, func(req Request) error { _, err := cli.Issue(t.Context(), req); return err })
	})
}

// legoBinary returns the lego binary from PROBEROTATOR_TEST_LEGO or PATH, skipping without it.
func legoBinary(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("PROBEROTATOR_TEST_LEGO"); bin != "" {
		return bin
	}
	bin, err := exec.LookPath("lego")
	if err != nil {
		t.Skip("no lego binary, set PROBEROTATOR_TEST_LEGO")
	}
	return bin
}
