package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDomainToASCII(t *testing.T) {
	tbl := []struct{ name, in, want string }{
		{name: "ascii", in: "Example.com", want: "Example.com"},
		{name: "ascii wildcard", in: "*.example.com", want: "*.example.com"},
		{name: "punycode", in: "xn--d1abbgf6aiiy.xn--p1ai", want: "xn--d1abbgf6aiiy.xn--p1ai"},
		{name: "cyrillic", in: "президент.рф", want: "xn--d1abbgf6aiiy.xn--p1ai"},
		{name: "upper case", in: "Президент.РФ", want: "xn--d1abbgf6aiiy.xn--p1ai"},
		{name: "wildcard", in: "*.президент.рф", want: "*.xn--d1abbgf6aiiy.xn--p1ai"},
		{name: "mixed labels", in: "www.президент.рф", want: "www.xn--d1abbgf6aiiy.xn--p1ai"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			got, err := domainToASCII(tt.in)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestTargetToASCII(t *testing.T) {
	tbl := []struct{ name, in, want string }{
		{name: "ascii", in: "example.com:443", want: "example.com:443"},
		{name: "ipv6", in: "[::1]:443", want: "[::1]:443"},
		{name: "host", in: "президент.рф", want: "xn--d1abbgf6aiiy.xn--p1ai"},
		{name: "host and port", in: "президент.рф:443", want: "xn--d1abbgf6aiiy.xn--p1ai:443"},
		{name: "resolve", in: "президент.рф:443:10.0.0.5", want: "xn--d1abbgf6aiiy.xn--p1ai:443:10.0.0.5"},
		{name: "url", in: "https://президент.рф:8443/ping?a=b", want: "https://xn--d1abbgf6aiiy.xn--p1ai:8443/ping?a=b"},
		{name: "url with user", in: "https://u:p@президент.рф/", want: "https://u:p@xn--d1abbgf6aiiy.xn--p1ai/"},
		{name: "only the path is not ascii", in: "https://example.com/путь", want: "https://example.com/путь"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			got, err := targetToASCII(tt.in)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLoad_InternationalizedDomains(t *testing.T) {
	c, err := Load("testdata/idn.yml")
	require.NoError(t, err)
	require.Len(t, c.Certificates, 1)
	assert.Equal(t, []string{"xn--d1abbgf6aiiy.xn--p1ai", "*.xn--d1abbgf6aiiy.xn--p1ai"}, c.Certificates[0].Domains)
	assert.Equal(t, []string{"xn--d1abbgf6aiiy.xn--p1ai:443", "example.com:443"}, c.Certificates[0].ProbeTargets)
}

func TestLoad_InternationalizedDomainsInvalid(t *testing.T) {
	_, err := Load("testdata/idn_invalid.yml")
	require.ErrorContains(t, err, `certificates[0] (idn) domains: invalid name "прези дент.рф"`)
	require.ErrorContains(t, err, `certificates[0] (idn) probe_targets: invalid name "прези_дент.рф:443"`)
}
