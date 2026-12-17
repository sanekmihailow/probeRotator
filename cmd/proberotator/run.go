package main

import (
	"context"
	"fmt"
	"slices"
	"strings"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/deliver"
	"github.com/sanekmihailow/proberotator/pkg/history"
	"github.com/sanekmihailow/proberotator/pkg/rotator"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

// storageOpts is shared by commands that keep issued certificates.
type storageOpts struct {
	Storage string `long:"storage" env:"PROBEROTATOR_STORAGE" default:"/var/lib/proberotator" description:"storage dir for certificates and acme accounts"`
}

// historyOpts sets the rotation of <storage>/history.jsonl.
type historyOpts struct {
	HistoryMaxSize  int `long:"history-max-size" env:"PROBEROTATOR_HISTORY_MAX_SIZE" default:"10" description:"rotate the history file at this size, MB"`
	HistoryMaxFiles int `long:"history-max-files" env:"PROBEROTATOR_HISTORY_MAX_FILES" default:"10" description:"rotated history files to keep"`
}

func (o historyOpts) open(storage string) *history.Log {
	return history.NewWithRotation(storage, history.Rotation{MaxSizeMB: o.HistoryMaxSize, MaxFiles: o.HistoryMaxFiles})
}

// runCmd runs one renewal cycle, for cron or a systemd timer.
type runCmd struct {
	configOpts
	storageOpts
	historyOpts
	issuerOpts

	DryRun bool     `long:"dry-run" description:"probe and decide, issue and deploy nothing"`
	Force  bool     `long:"force" description:"issue even when days left are above the threshold"`
	Certs  []string `long:"cert" description:"process only this certificate, repeatable"`
}

func (c *runCmd) run(ctx context.Context) error {
	conf, err := config.Load(c.Config)
	if err != nil {
		return err
	}
	certs, err := selectCerts(conf.Certificates, c.Certs)
	if err != nil {
		return err
	}
	log.Printf("[DEBUG] run: config %s, storage %s, issuer %s, lego %s, renew before %d days, dry-run %v, force %v",
		c.Config, c.Storage, c.Issuer, c.Lego, c.RenewBeforeDays, c.DryRun, c.Force)
	issuer, check := c.newIssuer(conf, c.Storage)
	if err := checkProviders(ctx, check, certs, conf.DNS); err != nil {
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

	r := newRotator(conf, certs, st, issuer, c.open(c.Storage), c.RenewBeforeDays)
	r.DryRun, r.Force = c.DryRun, c.Force
	results, err := r.Run(ctx)
	logSummary(results)
	return err
}

// newRotator wires the rotator with the real probe, the issuer, ssh delivery and the store.
func newRotator(conf *config.Config, certs []config.Certificate, st *store.Store, issuer rotator.Issuer,
	hist *history.Log, renewBeforeDays int) *rotator.Rotator {
	return &rotator.Rotator{
		Certificates:    certs,
		DNS:             conf.DNS,
		RenewBeforeDays: renewBeforeDays,
		Prober:          newProber(conf.Probe),
		Issuer:          issuer,
		Deployer:        &deliver.Pusher{},
		Store:           st,
		History:         hist,
	}
}

// selectCerts returns the certificates with the given names, all of them when names is empty.
func selectCerts(all []config.Certificate, names []string) ([]config.Certificate, error) {
	if len(names) == 0 {
		return all, nil
	}
	var res []config.Certificate
	for _, name := range names {
		i := slices.IndexFunc(all, func(c config.Certificate) bool { return c.Name == name })
		if i < 0 {
			return nil, fmt.Errorf("certificate %q is not in the config", name)
		}
		res = append(res, all[i])
	}
	return res, nil
}

func logSummary(results []rotator.Result) {
	for _, r := range results {
		parts := []string{fmt.Sprintf("action=%s", r.Action)}
		if r.Probed {
			parts = append(parts, fmt.Sprintf("days_left=%d threshold=%d", r.DaysLeft, r.Threshold))
		}
		if len(r.Deployed) > 0 {
			parts = append(parts, "deployed="+strings.Join(r.Deployed, ","))
		}
		if len(r.Failed) > 0 {
			parts = append(parts, "pending="+strings.Join(r.Failed, ","))
		}
		if r.Err != nil {
			parts = append(parts, "error")
		}
		log.Printf("[INFO] summary %s: %s", r.Name, strings.Join(parts, " "))
	}
}
