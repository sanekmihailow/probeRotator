package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

func TestRunCmd_DryRun(t *testing.T) {
	t.Setenv("SELECTEL_API_TOKEN", "token")
	expiry := time.Now().AddDate(0, 0, 10).Unix()
	bb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "probe_success 1\nprobe_ssl_earliest_cert_expiry %d\n", expiry)
	}))
	defer bb.Close()

	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yml")
	require.NoError(t, os.WriteFile(cfg, []byte(`
probe:
  blackbox: {url: "`+bb.URL+`", module: tls_expiry}
acme: {email: admin@example.com}
dns: {default_provider: selectel}
certificates:
  - name: example
    domains: [example.com]
    probe_targets: ["example.com:443"]
    targets: [{host: web1, user: deploy, integration: nginx, nginx: {cert_path: /a.crt, key_path: /a.key}}]
`), 0o600))

	c := runCmd{configOpts: configOpts{Config: cfg, RenewBeforeDays: 30}, storageOpts: storageOpts{Storage: filepath.Join(dir, "st")},
		issuerOpts: issuerOpts{Issuer: issuerLib}, DryRun: true}
	require.NoError(t, c.run(t.Context()))

	st, err := store.New(filepath.Join(dir, "st"))
	require.NoError(t, err)
	_, _, err = st.Load("example")
	require.ErrorIs(t, err, store.ErrNotFound, "dry run issues nothing")
	require.NoError(t, st.Lock(), "lock is released after run")
	require.NoError(t, st.Unlock())

	t.Run("storage locked by another run", func(t *testing.T) {
		require.NoError(t, st.Lock())
		defer st.Unlock() //nolint:errcheck // test cleanup
		require.ErrorIs(t, c.run(t.Context()), store.ErrLocked)
	})

	t.Run("missing dns credentials fail before anything", func(t *testing.T) {
		t.Setenv("SELECTEL_API_TOKEN", "")
		require.ErrorContains(t, c.run(t.Context()), "failed to init dns provider selectel")
	})

	t.Run("unknown cert name", func(t *testing.T) {
		cc := c
		cc.Certs = []string{"nope"}
		require.ErrorContains(t, cc.run(t.Context()), `certificate "nope" is not in the config`)
	})
}

func TestSelectCerts(t *testing.T) {
	all := []config.Certificate{{Name: "a"}, {Name: "b"}, {Name: "c"}}
	tbl := []struct {
		name    string
		names   []string
		want    []string
		wantErr bool
	}{
		{name: "all by default", want: []string{"a", "b", "c"}},
		{name: "selected in given order", names: []string{"c", "a"}, want: []string{"c", "a"}},
		{name: "unknown", names: []string{"x"}, wantErr: true},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			got, err := selectCerts(all, tt.names)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			names := make([]string, 0, len(got))
			for _, c := range got {
				names = append(names, c.Name)
			}
			assert.Equal(t, tt.want, names)
		})
	}
}
