package probe

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrometheus_NotAfter(t *testing.T) {
	tbl := []struct {
		name         string
		fixture      string
		query        string
		wantQuery    string
		wantErr      string
		wantNoExpiry bool
	}{
		{name: "default query", fixture: "prom_ok.json", wantQuery: `min(probe_ssl_earliest_cert_expiry{instance="https://example.com"})`},
		{name: "custom query", fixture: "prom_ok.json", query: `probe_ssl_earliest_cert_expiry{target="%s",job="bb"}`,
			wantQuery: `probe_ssl_earliest_cert_expiry{target="https://example.com",job="bb"}`},
		{name: "smallest of several series", fixture: "prom_multi.json", query: `probe_ssl_earliest_cert_expiry{instance="%s"}`,
			wantQuery: `probe_ssl_earliest_cert_expiry{instance="https://example.com"}`},
		{name: "no series", fixture: "prom_empty.json", wantErr: "no certificate expiry", wantNoExpiry: true,
			wantQuery: `min(probe_ssl_earliest_cert_expiry{instance="https://example.com"})`},
		{name: "query error", fixture: "prom_error.json", wantErr: "bad_data: invalid parameter",
			wantQuery: `min(probe_ssl_earliest_cert_expiry{instance="https://example.com"})`},
	}

	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			data, err := os.ReadFile("testdata/" + tt.fixture)
			require.NoError(t, err)
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/api/v1/query", r.URL.Path)
				assert.Equal(t, tt.wantQuery, r.URL.Query().Get("query"))
				_, _ = w.Write(data)
			}))
			defer ts.Close()

			p := Prometheus{URL: ts.URL, Query: tt.query, Retry: Retry{Attempts: 1}}
			got, err := p.NotAfter(t.Context(), "https://example.com")
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Equal(t, tt.wantNoExpiry, isNoExpiry(err))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, wantExpiry, got)
		})
	}
}

func TestPromEscape(t *testing.T) {
	assert.Equal(t, `a\"b\\c`, promEscape(`a"b\c`))
}

func TestUnixTime(t *testing.T) {
	tbl := []struct {
		name    string
		ts      float64
		want    time.Time
		wantErr bool
	}{
		{name: "whole seconds", ts: 1786118400, want: wantExpiry},
		{name: "fraction", ts: 1786118400.5, want: wantExpiry.Add(500 * time.Millisecond)},
		{name: "zero", ts: 0, wantErr: true},
		{name: "negative", ts: -1, wantErr: true},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			got, err := unixTime(tt.ts)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func isNoExpiry(err error) bool { return errors.Is(err, ErrNoExpiry) }
