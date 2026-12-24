package probe

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
)

func TestParseTarget(t *testing.T) {
	tbl := []struct {
		name, in string
		want     Target
		wantErr  string
	}{
		{name: "host and port", in: "example.com:443", want: Target{Address: "example.com:443"}},
		{name: "url", in: "https://example.com:8443/ping", want: Target{Address: "https://example.com:8443/ping"}},
		{name: "ipv6 and port", in: "[2001:db8::1]:443", want: Target{Address: "[2001:db8::1]:443"}},
		{name: "resolve", in: "example.com:443:10.0.0.5", want: Target{Address: "10.0.0.5:443", Hostname: "example.com"}},
		{name: "resolve ipv6", in: "example.com:443:[2001:db8::1]", want: Target{Address: "[2001:db8::1]:443", Hostname: "example.com"}},
		{name: "resolve ipv6 without brackets", in: "example.com:443:2001:db8::1",
			want: Target{Address: "[2001:db8::1]:443", Hostname: "example.com"}},
		{name: "not an ip", in: "example.com:443:origin", wantErr: `"origin" is not an ip address`},
		{name: "list of addresses", in: "example.com:443:10.0.0.5,10.0.0.6", wantErr: "is not an ip address"},
		{name: "bad port", in: "example.com:https:10.0.0.5", wantErr: "is not host:port or host:port:ip"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTarget(tt.in)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestForeignNames(t *testing.T) {
	body := []byte("probe_success 1\n" + `probe_ssl_last_chain_info{issuer="CN=ca",subjectalternative="example.com,*.example.com"} 1` + "\n")
	assert.Empty(t, foreignNames(body, "example.com"))
	assert.Empty(t, foreignNames(body, "www.example.com"))
	assert.Equal(t, "example.com,*.example.com", foreignNames(body, "example.org"))
	assert.Empty(t, foreignNames([]byte("probe_success 1\n"), "example.org"), "names are not reported")
}

func TestBlackbox_NotAfterResolve(t *testing.T) {
	data, err := os.ReadFile("testdata/blackbox_ok.txt")
	require.NoError(t, err)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "10.0.0.5:443", r.URL.Query().Get("target"))
		assert.Equal(t, "example.com", r.URL.Query().Get("hostname"))
		_, _ = w.Write(data)
	}))
	defer ts.Close()
	b := Blackbox{URL: ts.URL, Module: "tls_expiry"}
	got, err := b.NotAfter(t.Context(), "example.com:443:10.0.0.5")
	require.NoError(t, err)
	assert.Equal(t, wantExpiry, got)

	_, err = b.NotAfter(t.Context(), "example.com:443:nope")
	require.ErrorContains(t, err, "is not an ip address")
}

// TestBlackbox_ResolveContainer probes nginx with two certificates through a real
// blackbox_exporter that shares its network, so the server is at 127.0.0.1 for the probe.
func TestBlackbox_ResolveContainer(t *testing.T) {
	if testing.Short() {
		t.Skip("container test")
	}
	ctx := t.Context()
	file := func(path string, data []byte) testcontainers.ContainerFile {
		return testcontainers.ContainerFile{Reader: strings.NewReader(string(data)), ContainerFilePath: path, FileMode: 0o644}
	}
	otherExpiry, siteExpiry := time.Now().Add(24*time.Hour), time.Now().Add(60*24*time.Hour)
	otherCert, otherKey, err := bundle.SelfSigned([]string{"other.example.org"}, otherExpiry)
	require.NoError(t, err)
	siteCert, siteKey, err := bundle.SelfSigned([]string{"example.com"}, siteExpiry)
	require.NoError(t, err)
	nginxConf := `
server { listen 443 ssl default_server; ssl_certificate /tmp/other.crt; ssl_certificate_key /tmp/other.key; }
server { listen 443 ssl; server_name example.com; ssl_certificate /tmp/site.crt; ssl_certificate_key /tmp/site.key; }
`
	web, err := testcontainers.Run(ctx, "nginx:alpine",
		testcontainers.WithExposedPorts("443/tcp", "9115/tcp"),
		testcontainers.WithFiles(file("/etc/nginx/conf.d/default.conf", []byte(nginxConf)),
			file("/tmp/other.crt", otherCert), file("/tmp/other.key", otherKey),
			file("/tmp/site.crt", siteCert), file("/tmp/site.key", siteKey)),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("443/tcp")))
	testcontainers.CleanupContainer(t, web)
	require.NoError(t, err)

	module, err := os.ReadFile("../../deployments/blackbox.yml")
	require.NoError(t, err)
	bb, err := testcontainers.Run(ctx, "prom/blackbox-exporter:v0.30.0",
		testcontainers.WithFiles(file("/etc/blackbox_exporter/config.yml", module)),
		testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
			hc.NetworkMode = container.NetworkMode("container:" + web.GetContainerID())
		}),
		testcontainers.WithWaitStrategy(wait.ForLog("Listening on")))
	testcontainers.CleanupContainer(t, bb)
	require.NoError(t, err)

	url, err := web.PortEndpoint(ctx, "9115/tcp", "http")
	require.NoError(t, err)
	b := Blackbox{URL: url, Module: "tls_expiry"}
	got, err := b.NotAfter(ctx, "example.com:443:127.0.0.1")
	require.NoError(t, err)
	assert.WithinDuration(t, siteExpiry, got, 2*time.Second, "certificate of the asked name")
	got, err = b.NotAfter(ctx, "127.0.0.1:443")
	require.NoError(t, err)
	assert.WithinDuration(t, otherExpiry, got, 2*time.Second, "default certificate without a name")

	resp, err := get(ctx, http.DefaultClient, url+"/probe?module=tls_expiry&target=127.0.0.1:443", nil)
	require.NoError(t, err)
	assert.Equal(t, "other.example.org", foreignNames(resp, "example.com"), "names as the real exporter reports them")
}
