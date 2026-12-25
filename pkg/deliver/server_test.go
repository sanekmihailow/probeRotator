package deliver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/deliver/mocks"
	"github.com/sanekmihailow/proberotator/pkg/history"
	"github.com/sanekmihailow/proberotator/pkg/integration"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

func agentCerts() []config.Certificate {
	return []config.Certificate{
		{Name: "example", Targets: []config.Target{
			{Transport: config.TransportAgent, AgentID: "web2", TokenEnv: "TOKEN_WEB2"},
			{Transport: config.TransportAgent, AgentID: "web3", TokenEnv: "TOKEN_WEB3"},
			{Transport: config.TransportSSH, Host: "web1"},
		}},
		{Name: "other", Targets: []config.Target{{Transport: config.TransportAgent, AgentID: "web4", TokenEnv: "TOKEN_WEB4"}}},
		{Name: "pending", Targets: []config.Target{{Transport: config.TransportAgent, AgentID: "web2", TokenEnv: "TOKEN_WEB2"}}},
	}
}

type metricsStub string

func (m metricsStub) WriteTo(w io.Writer) (int64, error) {
	n, err := io.WriteString(w, string(m))
	return int64(n), err
}

func TestServer_GetCert(t *testing.T) {
	t.Setenv("TOKEN_WEB2", "token-of-web2-agent")
	t.Setenv("TOKEN_WEB3", "token-of-web3-agent")
	t.Setenv("TOKEN_WEB4", "token-of-web4-agent")
	b := testBundle(t)
	st := &mocks.CertStoreMock{LoadFunc: func(name string) (bundle.Bundle, store.Meta, error) {
		switch name {
		case "example":
			return b, store.Meta{}, nil
		case "other":
			return bundle.Bundle{}, store.Meta{}, errors.New("disk failure")
		}
		return bundle.Bundle{}, store.Meta{}, store.ErrNotFound
	}}
	s := Server{Certificates: agentCerts(), Store: st, AllowPlainHTTP: true, Metrics: metricsStub("m 1\n")}
	require.NoError(t, s.Init())
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	etag := `"` + b.Fingerprint + `"`
	tbl := []struct {
		name, path, auth, ifNoneMatch string
		wantStatus                    int
	}{
		{name: "agent of the cert", path: "/v1/certs/example", auth: "Bearer token-of-web2-agent", wantStatus: 200},
		{name: "second agent of the cert", path: "/v1/certs/example", auth: "Bearer token-of-web3-agent", wantStatus: 200},
		{name: "agent of another cert", path: "/v1/certs/example", auth: "Bearer token-of-web4-agent", wantStatus: 401},
		{name: "no token", path: "/v1/certs/example", wantStatus: 401},
		{name: "not a bearer", path: "/v1/certs/example", auth: "Basic token-of-web2-agent", wantStatus: 401},
		{name: "unknown cert looks the same", path: "/v1/certs/nope", auth: "Bearer token-of-web2-agent", wantStatus: 401},
		{name: "not issued yet", path: "/v1/certs/pending", auth: "Bearer token-of-web2-agent", wantStatus: 404},
		{name: "store error", path: "/v1/certs/other", auth: "Bearer token-of-web4-agent", wantStatus: 500},
		{name: "not modified", path: "/v1/certs/example", auth: "Bearer token-of-web2-agent", ifNoneMatch: etag, wantStatus: 304},
		{name: "old etag gets the cert", path: "/v1/certs/example", auth: "Bearer token-of-web2-agent", ifNoneMatch: `"old"`,
			wantStatus: 200},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+tt.path, http.NoBody)
			require.NoError(t, err)
			if tt.auth != "" {
				req.Header.Set("Authorization", tt.auth)
			}
			if tt.ifNoneMatch != "" {
				req.Header.Set("If-None-Match", tt.ifNoneMatch)
			}
			resp, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			assert.Equal(t, tt.wantStatus, resp.StatusCode)
			if tt.wantStatus != http.StatusOK {
				return
			}
			assert.Equal(t, etag, resp.Header.Get("ETag"))
			assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
			var got bundle.Bundle
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
			assert.Equal(t, b.Fingerprint, got.Fingerprint)
			assert.Equal(t, b.Key, got.Key)
		})
	}

	t.Run("metrics and ping", func(t *testing.T) {
		for path, want := range map[string]string{"/metrics": "m 1\n", "/ping": "pong"} {
			resp, err := http.Get(ts.URL + path) //nolint:noctx // test
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode, path)
			assert.Equal(t, want, string(body), path)
		}
	})
}

func TestServer_Init(t *testing.T) {
	tbl := []struct {
		name     string
		tokens   map[string]string
		certs    []config.Certificate
		tlsCert  string
		tlsKey   string
		allowRaw bool
		wantErr  string
	}{
		{name: "empty token", tokens: map[string]string{"TOKEN_WEB2": "", "TOKEN_WEB3": "x", "TOKEN_WEB4": "y"},
			certs: agentCerts(), allowRaw: true, wantErr: "token env TOKEN_WEB2 of agent web2 is empty"},
		{name: "agents over plain http without opt-in", tokens: map[string]string{"TOKEN_WEB2": "a", "TOKEN_WEB3": "b", "TOKEN_WEB4": "c"},
			certs: agentCerts(), wantErr: "set tls cert and key, or allow plain http explicitly"},
		{name: "tls cert without key", certs: nil, tlsCert: "/a.crt", wantErr: "must be set together"},
		{name: "agents over tls", tokens: map[string]string{"TOKEN_WEB2": "a", "TOKEN_WEB3": "b", "TOKEN_WEB4": "c"},
			certs: agentCerts(), tlsCert: "/a.crt", tlsKey: "/a.key"},
		{name: "no agents, plain http for metrics is fine", certs: []config.Certificate{{Name: "x",
			Targets: []config.Target{{Transport: config.TransportSSH}}}}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.tokens {
				t.Setenv(k, v)
			}
			s := Server{Certificates: tt.certs, TLSCert: tt.tlsCert, TLSKey: tt.tlsKey, AllowPlainHTTP: tt.allowRaw}
			err := s.Init()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestServer_RunStopsOnCancel(t *testing.T) {
	s := Server{Listen: "127.0.0.1:0"}
	require.NoError(t, s.Init())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	cancel()
	require.NoError(t, <-done, "canceled server stops without error")
}

func TestServer_RecordsAgentFetches(t *testing.T) {
	t.Setenv("TOKEN_WEB2", "token-of-web2-agent")
	t.Setenv("TOKEN_WEB3", "token-of-web3-agent")
	t.Setenv("TOKEN_WEB4", "token-of-web4-agent")
	b := testBundle(t)
	st := &mocks.CertStoreMock{LoadFunc: func(string) (bundle.Bundle, store.Meta, error) { return b, store.Meta{}, nil }}
	var events []history.Event
	hist := &mocks.HistoryMock{RecordFunc: func(ev ...history.Event) error { events = append(events, ev...); return nil }}
	s := Server{Certificates: agentCerts(), Store: st, AllowPlainHTTP: true, History: hist}
	require.NoError(t, s.Init())
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	get := func(etag string) int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/v1/certs/example", http.NoBody)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer token-of-web3-agent")
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	assert.Equal(t, http.StatusOK, get(""))
	assert.Equal(t, http.StatusNotModified, get(`"`+b.Fingerprint+`"`))
	require.Len(t, events, 1, "only a download is recorded, not an unchanged answer")
	assert.Equal(t, history.Event{Cert: "example", Action: history.ActionAgentFetched, Target: "agent:web3",
		Fingerprint: b.Fingerprint, NotAfter: b.NotAfter}, events[0])
}

func TestServer_GetTargets(t *testing.T) {
	t.Setenv("TOKEN_WEB2", "token-of-web2-agent")
	t.Setenv("TOKEN_WEB3", "token-of-web3-agent")
	t.Setenv("TOKEN_WEB4", "token-of-web4-agent")
	certs := agentCerts()
	certs[0].Targets[0].Config = integration.Config{Type: "nginx", Nginx: &integration.FileOptions{CertPath: "/web2.crt", KeyPath: "/web2.key",
		ReloadCmd: "sudo -n /usr/bin/systemctl reload nginx"}}
	certs[1].Targets[0].Config = integration.Config{Type: "haproxy", HAProxy: &integration.HAProxyOptions{PemPath: "/web4.pem"}}
	s := Server{Certificates: certs, AllowPlainHTTP: true}
	require.NoError(t, s.Init())
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	tbl := []struct {
		name, auth string
		wantStatus int
		wantCerts  []string
	}{
		{name: "only its own targets", auth: "Bearer token-of-web2-agent", wantStatus: 200, wantCerts: []string{"example"}},
		{name: "another agent", auth: "Bearer token-of-web4-agent", wantStatus: 200, wantCerts: []string{"other"}},
		{name: "nothing described on the server", auth: "Bearer token-of-web3-agent", wantStatus: 200},
		{name: "unknown token", auth: "Bearer nope", wantStatus: 401},
		{name: "empty token", auth: "Bearer ", wantStatus: 401},
		{name: "not a bearer", auth: "token-of-web2-agent", wantStatus: 401},
		{name: "no token", wantStatus: 401},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/v1/targets", http.NoBody)
			require.NoError(t, err)
			req.Header.Set("Authorization", tt.auth)
			resp, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, tt.wantStatus, resp.StatusCode)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.NotContains(t, string(body), "token-of")
			if tt.wantStatus != http.StatusOK {
				return
			}
			targets, err := config.DecodeTargets(body)
			require.NoError(t, err)
			var got []string
			for _, target := range targets {
				got = append(got, target.Certificate)
			}
			assert.Equal(t, tt.wantCerts, got)
		})
	}
}
