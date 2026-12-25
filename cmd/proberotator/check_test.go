package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/probe"
)

func TestCheckCmd(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	tbl := []struct {
		name      string
		global    int
		expiry    map[string]time.Time // by target, missing target means probe error
		wantLines []string
		wantErr   string
	}{
		{name: "both fine", global: 30,
			expiry:    map[string]time.Time{"https://example.com": now.AddDate(0, 0, 60), "https://other.com": now.AddDate(0, 0, 31)},
			wantLines: []string{`example\s+https://example.com\s+2027-02-14\s+60\s+14\s+ok`, `other\s+https://other.com\s+2027-01-16\s+31\s+30\s+ok`}},
		{name: "equal to threshold renews", global: 30,
			expiry:    map[string]time.Time{"https://example.com": now.AddDate(0, 0, 14), "https://other.com": now.AddDate(0, 0, 30)},
			wantLines: []string{`example\s+\S+\s+\S+\s+14\s+14\s+renew`, `other\s+\S+\s+\S+\s+30\s+30\s+renew`}},
		{name: "global threshold from env", global: 45,
			expiry:    map[string]time.Time{"https://example.com": now.AddDate(0, 0, 40), "https://other.com": now.AddDate(0, 0, 40)},
			wantLines: []string{`example\s+\S+\s+\S+\s+40\s+14\s+ok`, `other\s+\S+\s+\S+\s+40\s+45\s+renew`}},
		{name: "probe error reported, others still checked", global: 30,
			expiry:    map[string]time.Time{"https://example.com": now.AddDate(0, 0, 60)},
			wantLines: []string{`example\s+\S+\s+\S+\s+60\s+14\s+ok`, `other\s+https://other.com\s+-\s+-\s+30\s+error`},
			wantErr:   "other: no certificate expiry"},
	}

	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			c := checkCmd{
				configOpts: configOpts{Config: "../../pkg/config/testdata/config.yml", RenewBeforeDays: tt.global},
				out:        &buf,
				now:        func() time.Time { return now },
				prober: &proberMock{NotAfterFunc: func(_ context.Context, target string) (time.Time, error) {
					if exp, ok := tt.expiry[target]; ok {
						return exp, nil
					}
					return time.Time{}, probe.ErrNoExpiry
				}},
			}
			err := c.run(t.Context())
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			for _, re := range tt.wantLines {
				assert.Regexp(t, re, buf.String())
			}
		})
	}
}

func TestCheckCmd_Cert(t *testing.T) {
	var buf bytes.Buffer
	c := checkCmd{configOpts: configOpts{Config: "../../pkg/config/testdata/config.yml", RenewBeforeDays: 30}, Certs: []string{"other"},
		out: &buf}
	mock := &proberMock{NotAfterFunc: func(context.Context, string) (time.Time, error) { return time.Now().AddDate(0, 0, 60), nil }}
	c.prober = mock
	require.NoError(t, c.run(t.Context()))
	require.Len(t, mock.NotAfterCalls(), 1, "other certificates are not probed")
	assert.Equal(t, "https://other.com", mock.NotAfterCalls()[0].Target)
	assert.NotContains(t, buf.String(), "https://example.com")

	c.Certs = []string{"nope"}
	require.ErrorContains(t, c.run(t.Context()), `certificate "nope" is not in the config`)
}

func TestNewProber(t *testing.T) {
	bb := newProber(config.Probe{Source: config.SourceBlackbox, Blackbox: config.Blackbox{URL: "http://bb:9115", Module: "m"}})
	assert.IsType(t, &probe.Blackbox{}, bb)
	pr := newProber(config.Probe{Source: config.SourcePrometheus, Prometheus: config.Prometheus{URL: "http://prom:9090"}})
	assert.IsType(t, &probe.Prometheus{}, pr)
}

func TestDecision(t *testing.T) {
	assert.Equal(t, "renew", decision(-1, 30))
	assert.Equal(t, "renew", decision(30, 30))
	assert.Equal(t, "ok", decision(31, 30))
}
