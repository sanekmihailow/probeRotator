package acme

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
)

// TestIssuer_IssueWithPebble issues real certificates from pebble, the test acme server,
// solving dns-01 through pebble-challtestsrv, the test dns server pebble validates against.
func TestIssuer_IssueWithPebble(t *testing.T) {
	if testing.Short() {
		t.Skip("container test")
	}
	ctx := t.Context()
	directory, challtestsrv := startPebble(ctx, t)

	i := Issuer{
		Email:                   "admin@example.com",
		Directory:               directory,
		KeyType:                 "ec256",
		AccountDir:              t.TempDir(),
		DisablePropagationCheck: true, // challtestsrv is not a real authoritative server
		HTTPClient: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // pebble's self-signed ca
		}},
		NewProvider: func(name string) (challenge.Provider, error) {
			assert.Equal(t, "challtestsrv", name)
			return &challtestsrvProvider{url: challtestsrv}, nil
		},
	}

	b, err := i.Issue(ctx, Request{Name: "example", Domains: []string{"example.test", "*.example.test"}, Provider: "challtestsrv"})
	require.NoError(t, err)
	assert.Equal(t, "example", b.Name)
	assert.Equal(t, []string{"example.test", "*.example.test"}, b.Domains)
	assert.True(t, b.NotAfter.After(time.Now().Add(24*time.Hour)), "not after %v", b.NotAfter)
	assert.NotEmpty(t, b.Key)
	assert.NotEmpty(t, b.Issuer, "chain must be returned separately")
	accDir, err := i.accountPath()
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(accDir, "account.json"))

	again, err := i.Issue(ctx, Request{Name: "example", Domains: []string{"example.test"}, Provider: "challtestsrv"})
	require.NoError(t, err, "second issue reuses the registered account")
	assert.NotEqual(t, b.Fingerprint, again.Fingerprint)
}

// startPebble runs challtestsrv and pebble on a shared network and returns pebble's
// directory url and challtestsrv's management url.
func startPebble(ctx context.Context, t *testing.T) (directory, challtestsrv string) {
	t.Helper()
	nw, err := network.New(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nw.Remove(context.Background()) })

	dnsSrv, err := testcontainers.Run(ctx, "ghcr.io/letsencrypt/pebble-challtestsrv:latest",
		testcontainers.WithCmd("-defaultIPv6", "", "-defaultIPv4", "127.0.0.1"),
		testcontainers.WithExposedPorts("8055/tcp"),
		network.WithNetwork([]string{"challtestsrv"}, nw),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("8055/tcp")),
	)
	testcontainers.CleanupContainer(t, dnsSrv)
	require.NoError(t, err)

	pebble, err := testcontainers.Run(ctx, "ghcr.io/letsencrypt/pebble:latest",
		testcontainers.WithCmd("-config", "test/config/pebble-config.json", "-dnsserver", "challtestsrv:8053"),
		testcontainers.WithEnv(map[string]string{"PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "0"}),
		testcontainers.WithExposedPorts("14000/tcp"),
		network.WithNetwork([]string{"pebble"}, nw),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("14000/tcp")),
	)
	testcontainers.CleanupContainer(t, pebble)
	require.NoError(t, err)

	pebbleURL, err := pebble.PortEndpoint(ctx, "14000/tcp", "https")
	require.NoError(t, err)
	challURL, err := dnsSrv.PortEndpoint(ctx, "8055/tcp", "http")
	require.NoError(t, err)
	return pebbleURL + "/dir", challURL
}

// challtestsrvProvider solves dns-01 by setting txt records through challtestsrv's api.
type challtestsrvProvider struct {
	url string
}

func (p *challtestsrvProvider) Present(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	return p.post("/set-txt", map[string]string{"host": info.EffectiveFQDN, "value": info.Value})
}

func (p *challtestsrvProvider) CleanUp(domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	return p.post("/clear-txt", map[string]string{"host": info.EffectiveFQDN})
}

func (p *challtestsrvProvider) post(path string, body map[string]string) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	resp, err := http.Post(p.url+path, "application/json", bytes.NewReader(data)) //nolint:noctx // test helper
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("challtestsrv %s: status %d", path, resp.StatusCode)
	}
	return nil
}
