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
