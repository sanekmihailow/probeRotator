package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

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
