package main

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateCmd(t *testing.T) {
	t.Setenv("CF_DNS_API_TOKEN", "token")
	t.Setenv("SELECTEL_API_TOKEN", "token")
	tbl := []struct {
		name     string
		global   int
		wantLine string
	}{
		{name: "own threshold wins", global: 30, wantLine: "- example: domains=example.com,*.example.com dns=cloudflare renew_before_days=14"},
		{name: "global threshold from env", global: 21, wantLine: "- other: domains=other.com dns=selectel renew_before_days=21"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			c := validateCmd{configOpts: configOpts{Config: "../../pkg/config/testdata/config.yml", RenewBeforeDays: tt.global},
				issuerOpts: issuerOpts{Issuer: issuerLib}, out: &buf}
			require.NoError(t, c.run(t.Context()))
			assert.Contains(t, buf.String(), tt.wantLine)
			assert.Contains(t, buf.String(), "target agent:web2 via agent")
		})
	}

	t.Run("missing dns credentials", func(t *testing.T) {
		t.Setenv("SELECTEL_API_TOKEN", "")
		c := validateCmd{configOpts: configOpts{Config: "../../pkg/config/testdata/config.yml"}, issuerOpts: issuerOpts{Issuer: issuerLib},
			out: &bytes.Buffer{}}
		require.ErrorContains(t, c.run(t.Context()), "failed to init dns provider selectel")
	})

	t.Run("lego binary missing", func(t *testing.T) {
		c := validateCmd{configOpts: configOpts{Config: "../../pkg/config/testdata/config.yml"},
			issuerOpts: issuerOpts{Issuer: issuerCLI, Lego: "/nonexistent/lego"}, out: &bytes.Buffer{}}
		require.ErrorContains(t, c.run(t.Context()), `lego binary "/nonexistent/lego" not found`)
	})

	t.Run("invalid config", func(t *testing.T) {
		c := validateCmd{configOpts: configOpts{Config: "../../pkg/config/testdata/invalid.yml"}, out: &bytes.Buffer{}}
		require.Error(t, c.run(t.Context()))
	})
}

func TestIsReservedEmail(t *testing.T) {
	tbl := []struct {
		email string
		want  bool
	}{
		{email: "admin@example.com", want: true},
		{email: "admin@mail.Example.org", want: true},
		{email: "admin@host.test", want: true},
		{email: "admin@myexample.com"},
		{email: "admin@example.com.ru"},
	}
	for _, tt := range tbl {
		t.Run(tt.email, func(t *testing.T) { assert.Equal(t, tt.want, isReservedEmail(tt.email)) })
	}
}

func TestValidateCmd_DNSAccounts(t *testing.T) {
	t.Setenv("SELECTELV2_USERNAME", "u")
	t.Setenv("SELECTELV2_PASSWORD", "p")
	t.Setenv("SELECTELV2_ACCOUNT_ID", "1")
	t.Setenv("SELECTELV2_PROJECT_ID", "p-1")
	t.Setenv("CF_CLIENT_TOKEN", "client-token")
	t.Setenv("SEL_B_USER", "user-b")
	t.Setenv("SEL_B_PASSWORD", "pass-b")

	var buf bytes.Buffer
	c := validateCmd{configOpts: configOpts{Config: "../../pkg/config/testdata/dns_accounts.yml", RenewBeforeDays: 30},
		issuerOpts: issuerOpts{Issuer: issuerLib}, out: &buf}
	require.NoError(t, c.run(t.Context()))
	assert.Contains(t, buf.String(), "- client: domains=client.example.org dns=cloudflare (account cf-client)")
	assert.Contains(t, buf.String(), "- main: domains=example.com dns=selectelv2 renew_before_days=30")

	t.Setenv("CF_CLIENT_TOKEN", "")
	err := c.run(t.Context())
	require.ErrorContains(t, err, "dns account cf-client: empty env vars [CF_CLIENT_TOKEN (for CF_DNS_API_TOKEN)]")
}
