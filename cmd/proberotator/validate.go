package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/config"
)

// validateCmd loads the config and prints the effective settings of every certificate.
type validateCmd struct {
	configOpts
	issuerOpts

	out io.Writer
}

func (c *validateCmd) run(ctx context.Context) error {
	conf, err := config.Load(c.Config)
	if err != nil {
		return err
	}
	if isReservedEmail(conf.ACME.Email) {
		log.Printf("[WARN] acme.email %s is on a domain reserved for examples, let's encrypt refuses to register it", conf.ACME.Email)
	}
	_, check := c.newIssuer(conf, "")
	if err := checkProviders(ctx, check, conf.Certificates, conf.DNS); err != nil {
		return fmt.Errorf("config is valid, but %w", err)
	}
	out := c.out
	if out == nil {
		out = os.Stdout
	}
	_, _ = fmt.Fprintf(out, "config %s is valid, probe source: %s, acme: %s, issuer: %s\n", c.Config, conf.Probe.Source,
		conf.ACME.Directory, c.Issuer)
	for _, cert := range conf.Certificates {
		dnsDesc := cert.Provider(conf.DNS)
		if cert.DNSAccount != "" {
			dnsDesc += " (account " + cert.DNSAccount + ")"
		}
		_, _ = fmt.Fprintf(out, "- %s: domains=%s dns=%s renew_before_days=%d probe=%s\n", cert.Name,
			strings.Join(cert.Domains, ","), dnsDesc, cert.RenewBefore(c.RenewBeforeDays), strings.Join(cert.ProbeTargets, ","))
		for _, t := range cert.Targets {
			_, _ = fmt.Fprintf(out, "    target %s via %s %s\n", t.ID(), t.Transport, t.Type)
		}
	}
	return nil
}

// isReservedEmail reports whether the domain is reserved for documentation and tests (rfc 2606),
// most likely left from the example config.
func isReservedEmail(email string) bool {
	domain := "." + strings.ToLower(email[strings.LastIndex(email, "@")+1:])
	for _, reserved := range []string{".example.com", ".example.net", ".example.org", ".example", ".test", ".invalid", ".localhost"} {
		if strings.HasSuffix(domain, reserved) {
			return true
		}
	}
	return false
}
