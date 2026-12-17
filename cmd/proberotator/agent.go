package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/deliver"
	"github.com/sanekmihailow/proberotator/pkg/executor"
)

// agentCmd runs on a target host: pulls certificates from the rotator daemon and installs
// them locally.
type agentCmd struct {
	Config   string        `short:"c" long:"config" env:"PROBEROTATOR_AGENT_CONFIG" default:"/etc/proberotator/agent.yml" description:"agent config file"`
	Server   string        `long:"server" env:"PROBEROTATOR_SERVER" description:"rotator api url, e.g. https://rotator:8443"`
	Token    string        `long:"token" env:"PROBEROTATOR_AGENT_TOKEN" description:"bearer token of this agent"`
	CACert   string        `long:"ca-cert" env:"PROBEROTATOR_AGENT_CA_CERT" description:"ca of the rotator api, system roots when empty"`
	Interval time.Duration `long:"interval" env:"PROBEROTATOR_AGENT_INTERVAL" default:"10m" description:"time between syncs"`
	Once     bool          `long:"once" description:"sync once and exit, for cron or a systemd timer"`
}

func (c *agentCmd) run(ctx context.Context) error {
	if c.Server == "" || c.Token == "" {
		return errors.New("server url and token are required")
	}
	u, err := url.Parse(c.Server)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("server %q is not an http(s) url", c.Server)
	}
	if u.Scheme == "http" {
		log.Printf("[WARN] %s is plain http, private keys travel unencrypted", c.Server)
	}
	log.Printf("[DEBUG] agent: server %s, config %s, ca %q, interval %s, once %v, token set %v",
		c.Server, c.Config, c.CACert, c.Interval, c.Once, c.Token != "")
	conf, err := config.LoadAgent(c.Config)
	if err != nil {
		return err
	}
	client, err := c.httpClient()
	if err != nil {
		return err
	}
	a := &deliver.Agent{Server: c.Server, Token: c.Token, Certificates: conf.Certificates, Executor: executor.Local{}, Client: client}
	if c.Once {
		return a.Sync(ctx)
	}
	if c.Interval < 10*time.Second {
		return fmt.Errorf("interval %s is too short, 10s at least", c.Interval)
	}
	log.Printf("[INFO] agent started, %d certificates from %s every %s", len(conf.Certificates), c.Server, c.Interval)
	return a.Run(ctx, c.Interval)
}

func (c *agentCmd) httpClient() (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CACert != "" {
		pemData, err := os.ReadFile(c.CACert)
		if err != nil {
			return nil, fmt.Errorf("failed to read ca cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("no certificates in %s", c.CACert)
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}, nil
}
