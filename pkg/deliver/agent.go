package deliver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	log "github.com/go-pkgz/lgr"
	"gopkg.in/yaml.v3"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/integration"
)

// Agent runs on a target host, pulls certificates from the rotator's api and installs them
// locally with the same integrations the rotator uses over ssh.
type Agent struct {
	Server       string // rotator api url, e.g. https://rotator:8443
	Token        string
	Remote       bool                      // targets come from the server, Certificates override them
	Certificates []config.AgentCertificate // what to install, from agent.yml
	Executor     integration.Executor      // executor.Local in production
	Client       *http.Client              // optional, 30s timeout when nil

	installed map[string]string // certificate and its settings -> fingerprint installed by this agent
	notes     []string          // overrides already logged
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
	certs, err := a.certificates(ctx)
	errs := []error{err}
	for _, c := range certs {
		if err := a.syncOne(ctx, c); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", c.Name, err))
		}
	}
	return errors.Join(errs...)
}

// certificates returns what to install: agent.yml, or the targets of the server merged with it.
// Certificates are returned along with an error about the targets that can't be used.
func (a *Agent) certificates(ctx context.Context) ([]config.AgentCertificate, error) {
	if !a.Remote {
		return a.Certificates, nil
	}
	resp, err := a.get(ctx, "/v1/targets", "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errors.New("the rotator doesn't send targets to agents, it must be 0.4.0 or newer")
	default:
		return nil, badAnswer(resp)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("failed to read targets: %w", err)
	}
	targets, decodeErr := config.DecodeTargets(data)
	certs, notes, mergeErr := config.MergeAgent(targets, a.Certificates)
	log.Printf("[DEBUG] %d targets from the server, %d certificates to install", len(targets), len(certs))
	for _, note := range notes {
		if !slices.Contains(a.notes, note) { // once, not on every sync
			log.Print(note)
		}
	}
	a.notes = notes
	return certs, errors.Join(decodeErr, mergeErr)
}

func (a *Agent) syncOne(ctx context.Context, c config.AgentCertificate) error {
	integ, err := integration.New(c.Config) // before the key is downloaded
	if err != nil {
		return err
	}
	settings, err := yaml.Marshal(c.Config)
	if err != nil {
		return fmt.Errorf("failed to encode settings: %w", err)
	}
	key := c.Name + "\n" + string(settings) // changed settings are installed again
	b, changed, err := a.fetch(ctx, c.Name, a.installed[key])
	if err != nil || !changed {
		return err
	}
	if _, err := integ.Deploy(ctx, a.Executor, b); err != nil {
		return fmt.Errorf("%s: %w", c.Type, err)
	}
	if a.installed == nil {
		a.installed = map[string]string{}
	}
	a.installed[key] = b.Fingerprint
	return nil
}

// get requests a path of the api, etag is optional.
func (a *Agent) get(ctx context.Context, path, etag string) (*http.Response, error) {
	url := strings.TrimRight(a.Server, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("failed to make request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	if etag != "" {
		req.Header.Set("If-None-Match", `"`+etag+`"`)
	}
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch from %s: %w", a.Server, err)
	}
	log.Printf("[DEBUG] GET %s, if-none-match %q: %d", url, etag, resp.StatusCode)
	return resp, nil
}

func badAnswer(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("rotator answered %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
}

// fetch returns the certificate when it differs from the installed one.
func (a *Agent) fetch(ctx context.Context, name, installed string) (bundle.Bundle, bool, error) {
	resp, err := a.get(ctx, "/v1/certs/"+name, installed)
	if err != nil {
		return bundle.Bundle{}, false, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		log.Printf("[DEBUG] %s: not changed", name)
		return bundle.Bundle{}, false, nil
	case http.StatusNotFound:
		log.Printf("[INFO] %s: not issued by the rotator yet", name)
		return bundle.Bundle{}, false, nil
	default:
		return bundle.Bundle{}, false, badAnswer(resp)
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
