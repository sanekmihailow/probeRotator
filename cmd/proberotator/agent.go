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
// them locally. With --remote the rotator also tells what to install where and how to reload.
type agentCmd struct {
	Config   string        `short:"c" long:"config" env:"PROBEROTATOR_AGENT_CONFIG" default:"/etc/proberotator/agent.yml" description:"agent config file"`
	Server   string        `long:"server" env:"PROBEROTATOR_SERVER" description:"rotator api url, e.g. https://rotator:8443"`
	Token    string        `long:"token" env:"PROBEROTATOR_AGENT_TOKEN" description:"bearer token of this agent"`
	CACert   string        `long:"ca-cert" env:"PROBEROTATOR_AGENT_CA_CERT" description:"ca of the rotator api, system roots when empty"`
	Remote   bool          `long:"remote" env:"PROBEROTATOR_AGENT_REMOTE" description:"take targets and commands from the rotator, the config file only overrides them"`
	Interval time.Duration `long:"interval" env:"PROBEROTATOR_AGENT_INTERVAL" default:"10m" description:"time between syncs"`
	Once     bool          `long:"once" description:"sync once and exit, for cron or a systemd timer"`

	geteuid func() int // os.Geteuid when nil
}

func (c *agentCmd) run(ctx context.Context) error {
	if c.Server == "" || c.Token == "" {
		return errors.New("server url and token are required")
	}
	u, err := url.Parse(c.Server)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("server %q is not an http(s) url", c.Server)
	}
	if c.Remote {
		if err := c.checkRemote(u); err != nil {
			return err
		}
	}
	if u.Scheme == "http" {
		log.Printf("[WARN] %s is plain http, private keys travel unencrypted", c.Server)
	}
	log.Printf("[DEBUG] agent: server %s, config %s, ca %q, remote %v, interval %s, once %v, token set %v",
		c.Server, c.Config, c.CACert, c.Remote, c.Interval, c.Once, c.Token != "")
	certs, err := c.loadCertificates()
	if err != nil {
		return err
	}
	client, err := c.httpClient()
	if err != nil {
		return err
	}
	a := &deliver.Agent{Server: c.Server, Token: c.Token, Remote: c.Remote, Certificates: certs,
		Executor: executor.Local{}, Client: client}
	if c.Once {
		return a.Sync(ctx)
	}
	if c.Interval < 10*time.Second {
		return fmt.Errorf("interval %s is too short, 10s at least", c.Interval)
	}
	log.Printf("[INFO] agent started, %d certificates in %s, targets from the server %v, sync with %s every %s",
		len(certs), c.Config, c.Remote, c.Server, c.Interval)
	return a.Run(ctx, c.Interval)
}

// checkRemote refuses setups where the commands of the rotator would run as root or could be
// replaced on the way: with --remote whoever controls the rotator runs commands as this user.
func (c *agentCmd) checkRemote(server *url.URL) error {
	if server.Scheme != "https" {
		return errors.New("commands from the rotator need https, plain http is refused with --remote")
	}
	geteuid := c.geteuid
	if geteuid == nil {
		geteuid = os.Geteuid
	}
	if geteuid() == 0 {
		return errors.New("the agent runs commands from the rotator with --remote, start it as its own user, not as root")
	}
	return nil
}

func (c *agentCmd) loadCertificates() ([]config.AgentCertificate, error) {
	if c.Remote {
		return config.LoadAgentOverrides(c.Config)
	}
	conf, err := config.LoadAgent(c.Config)
	if err != nil {
		return nil, err
	}
	return conf.Certificates, nil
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
