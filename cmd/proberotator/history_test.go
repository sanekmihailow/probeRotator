package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/history"
)

func TestHistoryCmd(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	days := 3
	require.NoError(t, history.New(dir).Record(
		history.Event{Time: now.AddDate(0, 0, -40), Cert: "old", Action: history.ActionIssued, Fingerprint: "0123456789abcdef0123"},
		history.Event{Time: now.Add(-2 * time.Hour), Cert: "client", Action: history.ActionIssued, Fingerprint: "fedcba9876543210ffff",
			NotAfter: now.AddDate(0, 0, 90), DaysLeft: &days, Provider: "cloudflare", Account: "cf-client"},
		history.Event{Time: now.Add(-time.Hour), Cert: "client", Action: history.ActionDeployFailed, Target: "web2", Error: "ssh refused"},
	))

	tbl := []struct {
		name      string
		cmd       historyCmd
		wantLines []string
		noLines   []string
	}{
		{name: "table", cmd: historyCmd{Limit: 50},
			wantLines: []string{`TIME`, `\sold\s+issued`, `client\s+issued\s+-\s+2027-03-17`,
				`was 3 days left, dns cloudflare \(account cf-client\), fingerprint fedcba987654`,
				`client\s+deploy_failed\s+web2`, `error: ssh refused`}},
		{name: "one certificate since 30d", cmd: historyCmd{Cert: "client", Since: "30d"},
			wantLines: []string{`client\s+issued`}, noLines: []string{"old"}},
		{name: "last event", cmd: historyCmd{Limit: 1}, wantLines: []string{`deploy_failed`}, noLines: []string{"issued"}},
		{name: "json", cmd: historyCmd{JSON: true, Since: "90m"}, wantLines: []string{`"action":"deploy_failed"`, `"error":"ssh refused"`},
			noLines: []string{`"action":"issued"`}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			c := tt.cmd
			c.Storage, c.out, c.now = dir, &buf, func() time.Time { return now }
			require.NoError(t, c.run(t.Context()))
			for _, want := range tt.wantLines {
				assert.Regexp(t, want, buf.String())
			}
			for _, no := range tt.noLines {
				assert.NotContains(t, buf.String(), no)
			}
		})
	}

	t.Run("empty storage", func(t *testing.T) {
		var buf bytes.Buffer
		c := historyCmd{storageOpts: storageOpts{Storage: t.TempDir()}, out: &buf}
		require.NoError(t, c.run(t.Context()))
		assert.Equal(t, 1, strings.Count(buf.String(), "\n"), "just the header")
	})
}

func TestParseSince(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	tbl := []struct {
		in      string
		want    time.Time
		wantErr bool
	}{
		{in: "", want: time.Time{}},
		{in: "30d", want: now.AddDate(0, 0, -30)},
		{in: "12h", want: now.Add(-12 * time.Hour)},
		{in: "2026-12-01", want: time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local)},
		{in: "-3d", wantErr: true},
		{in: "yesterday", wantErr: true},
	}
	for _, tt := range tbl {
		t.Run(tt.in, func(t *testing.T) {
			got, err := parseSince(tt.in, now)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.True(t, tt.want.Equal(got), "got %v", got)
		})
	}
}
