package main

import (
	"context"
	"fmt"
	"time"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/deliver"
	"github.com/sanekmihailow/proberotator/pkg/metrics"
	"github.com/sanekmihailow/proberotator/pkg/rotator"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

// daemonCmd runs renewal cycles on an interval and serves metrics and the agent api.
type daemonCmd struct {
	configOpts
	storageOpts
	historyOpts
	issuerOpts

	Interval       time.Duration `long:"interval" env:"PROBEROTATOR_INTERVAL" default:"6h" description:"time between renewal cycles"`
	Listen         string        `long:"listen" env:"PROBEROTATOR_LISTEN" default:":8443" description:"listen address for the agent api and /metrics"`
	TLSCert        string        `long:"tls-cert" env:"PROBEROTATOR_TLS_CERT" description:"tls certificate of the api (pem)"`
	TLSKey         string        `long:"tls-key" env:"PROBEROTATOR_TLS_KEY" description:"tls key of the api (pem)"`
	AllowPlainHTTP bool          `long:"allow-plain-http" env:"PROBEROTATOR_ALLOW_PLAIN_HTTP" description:"serve agents over plain http, e.g. behind a tls proxy"`
}

func (c *daemonCmd) run(ctx context.Context) error {
	if c.Interval < time.Minute {
		return fmt.Errorf("interval %s is too short, a minute at least", c.Interval)
	}
	conf, err := config.Load(c.Config)
	if err != nil {
		return err
	}
	log.Printf("[DEBUG] daemon: config %s, storage %s, issuer %s, lego %s, renew before %d days, interval %s, listen %s, tls %v",
		c.Config, c.Storage, c.Issuer, c.Lego, c.RenewBeforeDays, c.Interval, c.Listen, c.TLSCert != "")
	issuer, check := c.newIssuer(conf, c.Storage)
	if err := checkProviders(ctx, check, conf.Certificates, conf.DNS); err != nil {
		return err
	}
	st, err := store.New(c.Storage)
	if err != nil {
		return err
	}
	if err := st.Lock(); err != nil {
		return err
	}
	defer func() {
		if err := st.Unlock(); err != nil {
			log.Printf("[WARN] failed to unlock storage: %v", err)
		}
	}()

	reg := newMetrics()
	r := newRotator(conf, conf.Certificates, st, issuer, c.open(c.Storage), c.RenewBeforeDays)
	srv := &deliver.Server{Listen: c.Listen, TLSCert: c.TLSCert, TLSKey: c.TLSKey, AllowPlainHTTP: c.AllowPlainHTTP,
		Certificates: conf.Certificates, Store: st, Metrics: reg, History: r.History, Version: revision}
	if err := srv.Init(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	srvErr := make(chan error, 1)
	go func() { srvErr <- srv.Run(ctx) }()

	log.Printf("[INFO] daemon started, %d certificates, cycle every %s", len(conf.Certificates), c.Interval)
	ticker := time.NewTicker(c.Interval)
	defer ticker.Stop()
	for {
		results, err := r.Run(ctx)
		logSummary(results)
		recordCycle(reg, results, err, time.Now())
		select {
		case <-ctx.Done():
			return <-srvErr
		case err := <-srvErr:
			return err
		case <-ticker.C:
		}
	}
}

func newMetrics() *metrics.Registry {
	reg := metrics.New()
	reg.Describe("proberotator_build_info", "gauge", "proberotator version")
	reg.Describe("proberotator_cert_days_left", "gauge", "days left on the served certificate, as seen by the probe")
	reg.Describe("proberotator_cert_threshold_days", "gauge", "renewal threshold of the certificate in days")
	reg.Describe("proberotator_cert_ok", "gauge", "1 when the last cycle of the certificate had no errors")
	reg.Describe("proberotator_cert_pending_targets", "gauge", "targets the certificate failed to deploy to in the last cycle")
	reg.Describe("proberotator_issues_total", "counter", "certificate issues by result")
	reg.Describe("proberotator_deploys_total", "counter", "deploys to targets by result")
	reg.Describe("proberotator_cycles_total", "counter", "renewal cycles")
	reg.Describe("proberotator_last_cycle_timestamp_seconds", "gauge", "end of the last renewal cycle")
	reg.Describe("proberotator_last_cycle_success", "gauge", "1 when the last cycle had no errors")
	reg.Set("proberotator_build_info", 1, "version", revision)
	return reg
}

// recordCycle updates metrics with the results of one cycle.
func recordCycle(reg *metrics.Registry, results []rotator.Result, err error, now time.Time) {
	for _, r := range results {
		if r.Probed {
			reg.Set("proberotator_cert_days_left", float64(r.DaysLeft), "name", r.Name)
		}
		reg.Set("proberotator_cert_threshold_days", float64(r.Threshold), "name", r.Name)
		reg.Set("proberotator_cert_ok", boolValue(r.Err == nil), "name", r.Name)
		reg.Set("proberotator_cert_pending_targets", float64(len(r.Failed)), "name", r.Name)
		switch r.Action {
		case rotator.ActionIssued:
			reg.Add("proberotator_issues_total", 1, "name", r.Name, "result", "success")
		case rotator.ActionFailed:
			reg.Add("proberotator_issues_total", 1, "name", r.Name, "result", "failure")
		}
		if len(r.Deployed) > 0 {
			reg.Add("proberotator_deploys_total", float64(len(r.Deployed)), "name", r.Name, "result", "success")
		}
		if len(r.Failed) > 0 {
			reg.Add("proberotator_deploys_total", float64(len(r.Failed)), "name", r.Name, "result", "failure")
		}
	}
	reg.Add("proberotator_cycles_total", 1)
	reg.Set("proberotator_last_cycle_timestamp_seconds", float64(now.Unix()))
	reg.Set("proberotator_last_cycle_success", boolValue(err == nil))
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
