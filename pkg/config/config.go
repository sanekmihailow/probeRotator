// Package config loads and validates the yaml configuration of the rotator and of the agent.
// Scalar runtime settings (storage dir, renew threshold, intervals, listen address) are cli
// flags with env vars, the yaml holds only structured data: probe, acme, dns and certificates.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sanekmihailow/proberotator/pkg/integration"
	"github.com/sanekmihailow/proberotator/pkg/probe"
)

// transports supported by deploy targets
const (
	TransportSSH   = "ssh"
	TransportAgent = "agent"
)

// probe sources
const (
	SourceBlackbox   = "blackbox"
	SourcePrometheus = "prometheus"
)

// Config is the rotator configuration, used by run, daemon, check and deploy commands.
type Config struct {
	Probe        Probe         `yaml:"probe"`
	ACME         ACME          `yaml:"acme"`
	DNS          DNS           `yaml:"dns"`
	Certificates []Certificate `yaml:"certificates"`
	Templates    any           `yaml:"templates"` // a place for yaml anchors, not used by itself
}

// Probe selects where certificate expiry is read from.
type Probe struct {
	Source     string     `yaml:"source"` // blackbox (default) or prometheus
	Blackbox   Blackbox   `yaml:"blackbox"`
	Prometheus Prometheus `yaml:"prometheus"`
}

// Blackbox is a blackbox_exporter queried directly via /probe.
type Blackbox struct {
	URL     string        `yaml:"url"`
	Module  string        `yaml:"module"` // default http_2xx
	Timeout time.Duration `yaml:"timeout"`
}

// Prometheus is a prometheus server that already scrapes blackbox_exporter.
type Prometheus struct {
	URL     string        `yaml:"url"`
	Query   string        `yaml:"query"` // %s is replaced by the probe target
	Timeout time.Duration `yaml:"timeout"`
}

// ACME describes the CA account.
type ACME struct {
	Email     string `yaml:"email"`
	Directory string `yaml:"directory"` // default let's encrypt production
	KeyType   string `yaml:"key_type"`  // ec256 (default), ec384, rsa2048, rsa4096
}

// DNS configures the dns-01 challenge. Provider credentials come from env vars,
// exactly as documented for lego, e.g. SELECTEL_API_TOKEN or CF_DNS_API_TOKEN.
type DNS struct {
	DefaultProvider         string                `yaml:"default_provider"`
	Resolvers               []string              `yaml:"resolvers"`                 // recursive nameservers for propagation checks, optional
	DisablePropagationCheck bool                  `yaml:"disable_propagation_check"` // don't wait for the txt record to show up
	Accounts                map[string]DNSAccount `yaml:"accounts"`                  // providers with their own credentials, see dns.go
}

// Certificate is one certificate to watch, renew and deploy.
type Certificate struct {
	Name            string   `yaml:"name"`
	Domains         []string `yaml:"domains"`
	DNSProvider     string   `yaml:"dns_provider"`      // overrides dns.default_provider
	DNSAccount      string   `yaml:"dns_account"`       // a dns.accounts entry: provider with its own credentials
	RenewBeforeDays *int     `yaml:"renew_before_days"` // overrides PROBEROTATOR_RENEW_BEFORE_DAYS
	ProbeTargets    []string `yaml:"probe_targets"`     // host:port, host:port:ip as in curl --resolve, or a url
	Verify          bool     `yaml:"verify"`            // probe again after deploy
	Targets         []Target `yaml:"targets"`
}

// Target is a host the certificate is delivered to.
type Target struct {
	Name      string `yaml:"name"`      // optional, defaults to host or agent id
	Transport string `yaml:"transport"` // ssh (default) or agent

	// ssh transport
	Host                  string `yaml:"host"`
	User                  string `yaml:"user"`
	KeyFile               string `yaml:"key_file"`
	KeyPassphraseEnv      string `yaml:"key_passphrase_env"`
	KnownHosts            string `yaml:"known_hosts"`
	InsecureIgnoreHostKey bool   `yaml:"insecure_ignore_host_key"`

	integration.Config `yaml:",inline"`

	// agent transport
	AgentID  string `yaml:"agent_id"`
	TokenEnv string `yaml:"token_env"` // env var with the agent's bearer token
}

// ID returns a stable identifier of the target, used in logs, metrics and pending state.
func (t Target) ID() string {
	switch {
	case t.Name != "":
		return t.Name
	case t.Transport == TransportAgent:
		return "agent:" + t.AgentID
	default:
		return t.Host
	}
}

// RenewBefore returns the renewal threshold in days: the certificate's own value if set,
// otherwise the global one from PROBEROTATOR_RENEW_BEFORE_DAYS.
func (c Certificate) RenewBefore(global int) int {
	if c.RenewBeforeDays != nil {
		return *c.RenewBeforeDays
	}
	return global
}

var nameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

// Load reads, defaults and validates the rotator config.
func Load(path string) (*Config, error) {
	var c Config
	if err := decodeFile(path, &c); err != nil {
		return nil, err
	}
	c.setDefaults()
	if err := errors.Join(c.domainsToASCII(), c.Validate()); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) setDefaults() {
	if c.Probe.Source == "" {
		c.Probe.Source = SourceBlackbox
	}
	if c.Probe.Blackbox.Module == "" {
		c.Probe.Blackbox.Module = "http_2xx"
	}
	if c.ACME.Directory == "" {
		c.ACME.Directory = "https://acme-v02.api.letsencrypt.org/directory"
	}
	if c.ACME.KeyType == "" {
		c.ACME.KeyType = "ec256"
	}
	for i := range c.Certificates {
		for j := range c.Certificates[i].Targets {
			if c.Certificates[i].Targets[j].Transport == "" {
				c.Certificates[i].Targets[j].Transport = TransportSSH
			}
		}
	}
}

// Validate checks the config for errors that would otherwise surface only at renewal time.
func (c *Config) Validate() error {
	errs := []error{c.validateProbe(), c.validateACME(), c.DNS.validateAccounts()}
	if len(c.Certificates) == 0 {
		errs = append(errs, errors.New("no certificates configured"))
	}
	names := map[string]bool{}
	keystores := map[string][]keystoreUser{}
	for i, cert := range c.Certificates {
		where := fmt.Sprintf("certificates[%d] (%s)", i, cert.Name)
		if names[cert.Name] {
			errs = append(errs, fmt.Errorf("%s: duplicate name", where))
		}
		names[cert.Name] = true
		errs = append(errs, cert.validate(where, c.DNS), cert.validateProbeTargets(where, c.Probe.Source))
		for _, t := range cert.Targets {
			if use, ok := t.KeystoreUse(cert.Name); ok {
				key := t.Host + ":" + use.File
				if t.Transport == TransportAgent {
					key = "agent " + t.AgentID + ":" + use.File
				}
				keystores[key] = append(keystores[key], keystoreUser{cert: cert.Name, use: use})
			}
		}
	}
	errs = append(errs, checkKeystores(keystores))
	return errors.Join(errs...)
}

func (c *Config) validateProbe() error {
	switch c.Probe.Source {
	case SourceBlackbox:
		return checkURL("probe.blackbox.url", c.Probe.Blackbox.URL)
	case SourcePrometheus:
		q := c.Probe.Prometheus.Query
		if q != "" && !strings.Contains(q, "%s") {
			return errors.Join(checkURL("probe.prometheus.url", c.Probe.Prometheus.URL),
				errors.New("probe.prometheus.query must contain %s, it is replaced by the probe target"))
		}
		return checkURL("probe.prometheus.url", c.Probe.Prometheus.URL)
	default:
		return fmt.Errorf("probe.source must be %q or %q, got %q", SourceBlackbox, SourcePrometheus, c.Probe.Source)
	}
}

func (c *Config) validateACME() error {
	var errs []error
	if c.ACME.Email == "" {
		errs = append(errs, errors.New("acme.email is required"))
	}
	errs = append(errs, checkURL("acme.directory", c.ACME.Directory))
	switch c.ACME.KeyType {
	case "ec256", "ec384", "rsa2048", "rsa4096":
	default:
		errs = append(errs, fmt.Errorf("acme.key_type %q is not one of ec256, ec384, rsa2048, rsa4096", c.ACME.KeyType))
	}
	return errors.Join(errs...)
}

func (c Certificate) validate(where string, dns DNS) error {
	var errs []error
	if !nameRe.MatchString(c.Name) {
		errs = append(errs, fmt.Errorf("%s: name must match %s", where, nameRe))
	}
	if len(c.Domains) == 0 {
		errs = append(errs, fmt.Errorf("%s: no domains", where))
	}
	errs = append(errs, c.validateDNS(where, dns))
	if c.RenewBeforeDays != nil && *c.RenewBeforeDays <= 0 {
		errs = append(errs, fmt.Errorf("%s: renew_before_days must be positive", where))
	}
	if len(c.ProbeTargets) == 0 {
		errs = append(errs, fmt.Errorf("%s: no probe_targets", where))
	}
	if len(c.Targets) == 0 {
		errs = append(errs, fmt.Errorf("%s: no targets", where))
	}
	ids := map[string]bool{}
	for j, t := range c.Targets {
		twhere := fmt.Sprintf("%s targets[%d] (%s)", where, j, t.ID())
		if ids[t.ID()] {
			errs = append(errs, fmt.Errorf("%s: duplicate target id, set distinct names", twhere))
		}
		ids[t.ID()] = true
		errs = append(errs, t.validate(twhere))
	}
	return errors.Join(errs...)
}

func (t Target) validate(where string) error {
	switch t.Transport {
	case TransportSSH:
		var errs []error
		if t.Host == "" || t.User == "" {
			errs = append(errs, fmt.Errorf("%s: ssh transport needs host and user", where))
		}
		if err := t.Validate(); err != nil { // integration config of the target
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
		if t.Kubernetes != nil && t.Kubernetes.InCluster {
			errs = append(errs, fmt.Errorf("%s: kubernetes in_cluster is for an agent running in the cluster, not for ssh", where))
		}
		return errors.Join(errs...)
	case TransportAgent:
		if t.AgentID == "" || t.TokenEnv == "" {
			return fmt.Errorf("%s: agent transport needs agent_id and token_env", where)
		}
		if t.Config == (integration.Config{}) {
			return nil // the agent has its own config for the certificate
		}
		// the keystore password is in the environment of the agent, not here
		if err := t.Validate(); err != nil && !errors.Is(err, integration.ErrNoPassword) {
			return fmt.Errorf("%s: %w", where, err)
		}
		return nil
	default:
		return fmt.Errorf("%s: transport must be %q or %q, got %q", where, TransportSSH, TransportAgent, t.Transport)
	}
}

func (c Certificate) validateProbeTargets(where, source string) error {
	var errs []error
	for _, s := range c.ProbeTargets {
		target, err := probe.ParseTarget(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
			continue
		}
		if target.Hostname != "" && source == SourcePrometheus {
			errs = append(errs, fmt.Errorf("%s: probe target %q: an ip address needs probe.source blackbox, "+
				"prometheus makes its probes itself", where, s))
		}
	}
	return errors.Join(errs...)
}

func checkURL(field, raw string) error {
	if raw == "" {
		return fmt.Errorf("%s is required", field)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s: %q is not an http(s) url", field, raw)
	}
	return nil
}

// decodeFile decodes yaml strictly: an unknown key is an error, so a typo can't silently
// disable a setting.
func decodeFile(path string, out any) error {
	data, err := os.ReadFile(path) //nolint:gosec // path comes from the operator
	if err != nil {
		return fmt.Errorf("failed to read config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("failed to parse config %s: %w", path, err)
	}
	return nil
}
