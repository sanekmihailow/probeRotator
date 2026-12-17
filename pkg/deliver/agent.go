package deliver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/integration"
)

// Agent runs on a target host, pulls certificates from the rotator's api and installs them
// locally with the same integrations the rotator uses over ssh.
type Agent struct {
	Server       string // rotator api url, e.g. https://rotator:8443
	Token        string
	Certificates []config.AgentCertificate
	Executor     integration.Executor // executor.Local in production
	Client       *http.Client         // optional, 30s timeout when nil

	installed map[string]string // certificate name -> fingerprint installed by this agent
}

// Run syncs right away and then on every interval until ctx is canceled.
func (a *Agent) Run(ctx context.Context, interval time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := a.Sync(ctx); err != nil {
			log.Printf("[ERROR] sync failed, will retry in %s: %v", interval, err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Sync fetches every configured certificate once and installs the changed ones.
func (a *Agent) Sync(ctx context.Context) error {
	var errs []error
	for _, c := range a.Certificates {
		if err := a.syncOne(ctx, c); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (a *Agent) syncOne(ctx context.Context, c config.AgentCertificate) error {
	b, changed, err := a.fetch(ctx, c.Name)
	if err != nil || !changed {
		return err
	}
	integ, err := integration.New(c.Config)
	if err != nil {
		return err
	}
	if _, err := integ.Deploy(ctx, a.Executor, b); err != nil {
		return fmt.Errorf("%s: %w", c.Type, err)
	}
	if a.installed == nil {
		a.installed = map[string]string{}
	}
	a.installed[c.Name] = b.Fingerprint
	return nil
}

// fetch returns the certificate when it differs from the installed one.
func (a *Agent) fetch(ctx context.Context, name string) (bundle.Bundle, bool, error) {
	url := strings.TrimRight(a.Server, "/") + "/v1/certs/" + name
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return bundle.Bundle{}, false, fmt.Errorf("failed to make request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	if fp := a.installed[name]; fp != "" {
		req.Header.Set("If-None-Match", `"`+fp+`"`)
	}
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return bundle.Bundle{}, false, fmt.Errorf("failed to fetch from %s: %w", a.Server, err)
	}
	defer resp.Body.Close()
	log.Printf("[DEBUG] %s: GET %s, if-none-match %q: %d", name, url, req.Header.Get("If-None-Match"), resp.StatusCode)

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		log.Printf("[DEBUG] %s: not changed", name)
		return bundle.Bundle{}, false, nil
	case http.StatusNotFound:
		log.Printf("[INFO] %s: not issued by the rotator yet", name)
		return bundle.Bundle{}, false, nil
	default:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return bundle.Bundle{}, false, fmt.Errorf("rotator answered %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var got bundle.Bundle
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&got); err != nil {
		return bundle.Bundle{}, false, fmt.Errorf("failed to decode certificate: %w", err)
	}
	// rebuild from pem, so a broken or tampered answer never reaches the integration
	b, err := bundle.New(name, got.Domains, got.Cert, got.Key, got.Issuer)
	if err != nil {
		return bundle.Bundle{}, false, fmt.Errorf("rotator sent a bad certificate: %w", err)
	}
	if etag := strings.Trim(resp.Header.Get("ETag"), `"`); etag != "" && etag != b.Fingerprint {
		return bundle.Bundle{}, false, fmt.Errorf("fingerprint %s doesn't match etag %s", shortFP(b.Fingerprint), shortFP(etag))
	}
	return b, true, nil
}
