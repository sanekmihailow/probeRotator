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

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/internal/pebbletest"
)

// TestLib_IssueWithPebble issues real certificates from pebble, the test acme server,
// solving dns-01 through pebble-challtestsrv, the test dns server pebble validates against.
func TestLib_IssueWithPebble(t *testing.T) {
	ctx := t.Context()
	pebble := pebbletest.Start(t)

	i := Lib{
		Email:                   "admin@example.com",
		Directory:               pebble.Directory,
		KeyType:                 "ec256",
		AccountDir:              t.TempDir(),
		DisablePropagationCheck: true, // challtestsrv is not a real authoritative server
		HTTPClient: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // pebble's self-signed ca
		}},
		NewProvider: func(name string, _ map[string]string) (challenge.Provider, error) {
			assert.Equal(t, "challtestsrv", name)
			return &challtestsrvProvider{url: pebble.Challtestsrv}, nil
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

// challtestsrvProvider solves dns-01 by setting txt records through challtestsrv's api.
type challtestsrvProvider struct {
	url string
}

func (p *challtestsrvProvider) Present(ctx context.Context, domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(ctx, domain, keyAuth)
	return p.post("/set-txt", map[string]string{"host": info.EffectiveFQDN, "value": info.Value})
}

func (p *challtestsrvProvider) CleanUp(ctx context.Context, domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(ctx, domain, keyAuth)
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
