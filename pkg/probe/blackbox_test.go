package probe

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var wantExpiry = time.Unix(1786118400, 0).UTC()

func TestBlackbox_NotAfter(t *testing.T) {
	tbl := []struct {
		name         string
		fixture      string
		status       int
		failFirst    int // number of initial requests answered with 500
		wantErr      string
		wantNoExpiry bool
		wantRequests int32
	}{
		{name: "ok", fixture: "blackbox_ok.txt", status: 200, wantRequests: 1},
		{name: "http failed but tls ok", fixture: "blackbox_http_failed_tls_ok.txt", status: 200, wantRequests: 1},
		{name: "tls failed is final", fixture: "blackbox_tls_failed.txt", status: 200, wantNoExpiry: true,
			wantErr: "probe_success=0 without probe_ssl_earliest_cert_expiry", wantRequests: 1},
		{name: "retried after 500", fixture: "blackbox_ok.txt", status: 200, failFirst: 2, wantRequests: 3},
		{name: "gives up after attempts", fixture: "blackbox_ok.txt", status: 200, failFirst: 5, wantErr: "unexpected status 500",
			wantRequests: 3},
		{name: "unknown module", fixture: "", status: 400, wantErr: "unexpected status 400", wantRequests: 3},
	}

	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var data []byte
			if tt.fixture != "" {
				var err error
				data, err = os.ReadFile("testdata/" + tt.fixture)
				require.NoError(t, err)
			}
			var requests atomic.Int32
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := requests.Add(1)
				assert.Equal(t, "/probe", r.URL.Path)
				assert.Equal(t, "http_2xx", r.URL.Query().Get("module"))
				assert.Equal(t, "https://example.com", r.URL.Query().Get("target"))
				assert.Equal(t, "10", r.Header.Get("X-Prometheus-Scrape-Timeout-Seconds"))
				if int(n) <= tt.failFirst {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write(data)
			}))
			defer ts.Close()

			b := Blackbox{URL: ts.URL + "/", Module: "http_2xx", Timeout: 10 * time.Second, Retry: Retry{Delay: time.Millisecond}}
			got, err := b.NotAfter(t.Context(), "https://example.com")
			assert.Equal(t, tt.wantRequests, requests.Load())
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

func TestBlackbox_NotAfterUnreachable(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	ts.Close()
	b := Blackbox{URL: ts.URL, Module: "http_2xx", Retry: Retry{Attempts: 2, Delay: time.Millisecond}}
	_, err := b.NotAfter(t.Context(), "https://example.com")
	require.ErrorContains(t, err, "failed to probe https://example.com via blackbox")
}

func TestParseMetrics(t *testing.T) {
	data, err := os.ReadFile("testdata/blackbox_ok.txt")
	require.NoError(t, err)
	m := parseMetrics(data)
	assert.InDelta(t, 1786118400.0, m["probe_ssl_earliest_cert_expiry"], 0)
	assert.InDelta(t, 1.0, m["probe_success"], 0)
	assert.NotContains(t, m, "probe_ssl_last_chain_info", "labeled samples are skipped")
	assert.NotContains(t, m, "probe_tls_version_info{version=\"TLS")
	assert.Empty(t, parseMetrics([]byte("garbage\nmetric notanumber\n")))
}
