package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad_DNSAccounts(t *testing.T) {
	c, err := Load("testdata/dns_accounts.yml")
	require.NoError(t, err)
	byName := map[string]Certificate{}
	for _, cert := range c.Certificates {
		byName[cert.Name] = cert
	}
	assert.Equal(t, "selectelv2", byName["main"].Provider(c.DNS), "global provider")
	assert.Equal(t, "cloudflare", byName["client"].Provider(c.DNS), "provider of the account")
	assert.Equal(t, "selectelv2", byName["other-selectel"].Provider(c.DNS))

	env, err := byName["main"].DNSEnv(c.DNS)
	require.NoError(t, err)
	assert.Nil(t, env, "no account: the global environment")

	t.Run("secrets from env, plain values from vars", func(t *testing.T) {
		t.Setenv("SEL_B_USER", "user-b")
		t.Setenv("SEL_B_PASSWORD", "pass-b")
		env, err := byName["other-selectel"].DNSEnv(c.DNS)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"SELECTELV2_USERNAME": "user-b", "SELECTELV2_PASSWORD": "pass-b",
			"SELECTELV2_ACCOUNT_ID": "123456", "SELECTELV2_PROJECT_ID": "p-1"}, env)
	})

	t.Run("empty secret env var", func(t *testing.T) {
		t.Setenv("CF_CLIENT_TOKEN", "")
		_, err := byName["client"].DNSEnv(c.DNS)
		require.ErrorContains(t, err, "dns account cf-client: empty env vars [CF_CLIENT_TOKEN (for CF_DNS_API_TOKEN)]")
	})
}

func TestLoad_DNSAccountsInvalid(t *testing.T) {
	_, err := Load("testdata/dns_accounts_invalid.yml")
	require.Error(t, err)
	for _, want := range []string{
		"dns.accounts.no-provider: provider is required",
		"dns.accounts.empty: no env and no vars",
		"dns.accounts.bad-names: env cf_token: not an env must map an env var name to an env var name",
		"dns.accounts.both: CF_DNS_API_TOKEN is set in both env and vars",
		`certificates[0] (unknown-account): unknown dns_account "nope"`,
		"certificates[1] (account-and-provider): dns_account and dns_provider are exclusive",
	} {
		assert.ErrorContains(t, err, want)
	}
}
