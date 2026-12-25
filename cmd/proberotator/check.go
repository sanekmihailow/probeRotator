package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/probe"
)

//go:generate moq -out prober_mock_test.go -skip-ensure -fmt goimports . prober

// prober reads the certificate expiry served at a target.
type prober interface {
	NotAfter(ctx context.Context, target string) (time.Time, error)
}

// checkCmd probes every certificate and prints days left and the renewal decision.
// It changes nothing, so it is safe to run anytime.
type checkCmd struct {
	configOpts

	Certs []string `long:"cert" description:"check only this certificate, repeatable"`

	out    io.Writer
	prober prober
	now    func() time.Time
}

func (c *checkCmd) run(ctx context.Context) error {
	conf, err := config.Load(c.Config)
	if err != nil {
		return err
	}
	certs, err := selectCerts(conf.Certificates, c.Certs)
	if err != nil {
		return err
	}
	if c.prober == nil {
		c.prober = newProber(conf.Probe)
	}
	if c.out == nil {
		c.out = os.Stdout
	}
	if c.now == nil {
		c.now = time.Now
	}

	tw := tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "CERTIFICATE\tTARGET\tNOT AFTER\tDAYS LEFT\tTHRESHOLD\tDECISION")
	var errs []error
	for _, cert := range certs {
		threshold := cert.RenewBefore(c.RenewBeforeDays)
		for _, target := range cert.ProbeTargets {
			notAfter, err := c.prober.NotAfter(ctx, target)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", cert.Name, err))
				_, _ = fmt.Fprintf(tw, "%s\t%s\t-\t-\t%d\terror\n", cert.Name, target, threshold)
				continue
			}
			days := bundle.DaysLeft(notAfter, c.now())
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\n", cert.Name, target,
				notAfter.Format(time.DateOnly), days, threshold, decision(days, threshold))
		}
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("failed to write report: %w", err)
	}
	return errors.Join(errs...)
}

// decision is "renew" when days left reached the threshold, the comparison is inclusive.
func decision(daysLeft, threshold int) string {
	if daysLeft <= threshold {
		return "renew"
	}
	return "ok"
}

// newProber makes the probe source selected in the config.
func newProber(p config.Probe) prober {
	if p.Source == config.SourcePrometheus {
		return &probe.Prometheus{URL: p.Prometheus.URL, Query: p.Prometheus.Query, Timeout: p.Prometheus.Timeout}
	}
	return &probe.Blackbox{URL: p.Blackbox.URL, Module: p.Blackbox.Module, Timeout: p.Blackbox.Timeout}
}
