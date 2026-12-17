// Package rotator runs one renewal cycle: read expiry from the probe source, issue a new
// certificate when days left reached the threshold, then deploy it to every target.
package rotator

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/acme"
	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

//go:generate moq -out mocks/prober.go -pkg mocks -skip-ensure -fmt goimports . Prober
//go:generate moq -out mocks/issuer.go -pkg mocks -skip-ensure -fmt goimports . Issuer
//go:generate moq -out mocks/deployer.go -pkg mocks -skip-ensure -fmt goimports . Deployer
//go:generate moq -out mocks/store.go -pkg mocks -skip-ensure -fmt goimports . Store

// Prober reads the expiry of the certificate served at a target.
type Prober interface {
	NotAfter(ctx context.Context, target string) (time.Time, error)
}

// Issuer obtains a new certificate.
type Issuer interface {
	Issue(ctx context.Context, req acme.Request) (bundle.Bundle, error)
}

// Deployer delivers a certificate to one target.
type Deployer interface {
	Deploy(ctx context.Context, cert config.Certificate, target config.Target, b bundle.Bundle) error
}

// Store keeps issued certificates and the targets they are not deployed to yet.
type Store interface {
	Load(name string) (bundle.Bundle, store.Meta, error)
	Save(b bundle.Bundle, issuedAt time.Time, pending []string) error
	SetPending(name string, pending []string) error
}

// actions reported in Result
const (
	ActionNone       = "none"       // days left above the threshold
	ActionIssued     = "issued"     // new certificate issued and deployed
	ActionRedeployed = "redeployed" // stored certificate is fresh, deployed again instead of reissuing
	ActionDryRun     = "dry-run"    // would issue, nothing changed
	ActionFailed     = "failed"     // issue failed, nothing deployed
)

// Rotator renews certificates.
type Rotator struct {
	Certificates    []config.Certificate
	DNS             config.DNS
	RenewBeforeDays int  // global threshold, a certificate's renew_before_days wins
	Force           bool // issue even when days left are above the threshold
	DryRun          bool // decide and log, change nothing

	Prober   Prober
	Issuer   Issuer
	Deployer Deployer
	Store    Store
	Now      func() time.Time // time.Now when nil
}

// Result describes what happened to one certificate.
type Result struct {
	Name      string
	Probed    bool // the probe answered, DaysLeft is valid
	DaysLeft  int  // as seen by the probe before any action
	Threshold int
	Action    string
	Deployed  []string // target ids deployed successfully in this cycle
	Failed    []string // target ids that failed and stay pending
	Err       error
}

// Run processes every certificate, one failure doesn't stop the others.
func (r *Rotator) Run(ctx context.Context) ([]Result, error) {
	results := make([]Result, 0, len(r.Certificates))
	var errs []error
	for _, cert := range r.Certificates {
		res := r.process(ctx, cert)
		if res.Err != nil {
			log.Printf("[ERROR] %s: %v", cert.Name, res.Err)
			errs = append(errs, fmt.Errorf("%s: %w", cert.Name, res.Err))
		}
		results = append(results, res)
	}
	return results, errors.Join(errs...)
}

func (r *Rotator) process(ctx context.Context, cert config.Certificate) Result {
	res := Result{Name: cert.Name, Threshold: cert.RenewBefore(r.RenewBeforeDays), Action: ActionNone}

	stored, meta, err := r.Store.Load(cert.Name)
	hasStored := err == nil && bundle.SameDomains(meta.Domains, cert.Domains)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Printf("[WARN] %s: stored certificate ignored: %v", cert.Name, err)
	}
	switch {
	case hasStored:
		log.Printf("[DEBUG] %s: stored certificate %.12s valid until %s, pending %v", cert.Name, stored.Fingerprint,
			stored.NotAfter.Format(time.DateOnly), meta.Pending)
	case err == nil:
		log.Printf("[DEBUG] %s: stored certificate is for %v, not %v, ignored", cert.Name, meta.Domains, cert.Domains)
	default:
		log.Printf("[DEBUG] %s: no stored certificate", cert.Name)
	}

	// finish deploys of an already issued certificate first, it is never reissued for that
	if hasStored && len(meta.Pending) > 0 && !r.DryRun {
		r.deploy(ctx, cert, stored, meta.Pending, &res)
	}

	notAfter, err := r.probe(ctx, cert)
	if err != nil {
		res.Err = errors.Join(res.Err, err)
		return res
	}
	res.Probed, res.DaysLeft = true, bundle.DaysLeft(notAfter, r.now())
	if res.DaysLeft > res.Threshold && !r.Force {
		log.Printf("[INFO] %s: %d days left, threshold %d, nothing to do", cert.Name, res.DaysLeft, res.Threshold)
		return res
	}

	// the stored certificate expires later than the served one, so it is newer than what the
	// probe sees: deploy it again instead of reissuing, repeated issues hit the ca rate limits
	if hasStored && stored.NotAfter.After(notAfter) && !r.Force {
		log.Printf("[WARN] %s: probe shows %d days left, but the stored certificate is valid until %s, redeploying it",
			cert.Name, res.DaysLeft, stored.NotAfter.Format(time.DateOnly))
		res.Action = ActionRedeployed
		if !r.DryRun {
			r.deploy(ctx, cert, stored, targetIDs(cert.Targets), &res)
		}
		return res
	}

	if r.DryRun {
		log.Printf("[INFO] %s: %d days left, threshold %d, would issue a new certificate", cert.Name, res.DaysLeft, res.Threshold)
		res.Action = ActionDryRun
		return res
	}
	return r.issueAndDeploy(ctx, cert, res)
}

// issueAndDeploy issues a certificate, stores it as pending for all targets and deploys it.
// Nothing is deployed when the issue fails.
func (r *Rotator) issueAndDeploy(ctx context.Context, cert config.Certificate, res Result) Result {
	log.Printf("[INFO] %s: %d days left, threshold %d, issuing", cert.Name, res.DaysLeft, res.Threshold)
	env, err := cert.DNSEnv(r.DNS)
	if err != nil {
		res.Err = errors.Join(res.Err, err)
		res.Action = ActionFailed
		return res
	}
	b, err := r.Issuer.Issue(ctx, acme.Request{Name: cert.Name, Domains: cert.Domains, Provider: cert.Provider(r.DNS),
		Account: cert.DNSAccount, Env: env})
	if err != nil {
		res.Err = errors.Join(res.Err, fmt.Errorf("failed to issue: %w", err))
		res.Action = ActionFailed
		return res
	}
	if err := r.Store.Save(b, r.now(), targetIDs(cert.Targets)); err != nil {
		res.Err = errors.Join(res.Err, fmt.Errorf("failed to store issued certificate: %w", err))
		res.Action = ActionFailed
		return res
	}
	res.Action = ActionIssued
	if days := bundle.DaysLeft(b.NotAfter, r.now()); days <= res.Threshold {
		log.Printf("[WARN] %s: the ca issued a certificate for %d days, not more than the threshold %d: "+
			"it will be renewed on every cycle, lower renew_before_days", cert.Name, days, res.Threshold)
	}
	r.deploy(ctx, cert, b, targetIDs(cert.Targets), &res)
	if res.Err != nil || !cert.Verify {
		return res
	}
	res.Err = r.verify(ctx, cert, res.Threshold)
	return res
}

// deploy delivers b to the targets with the given ids and stores which of them still fail.
func (r *Rotator) deploy(ctx context.Context, cert config.Certificate, b bundle.Bundle, ids []string, res *Result) {
	var failed []string
	var errs []error
	for _, t := range cert.Targets {
		if !slices.Contains(ids, t.ID()) {
			continue
		}
		if err := r.Deployer.Deploy(ctx, cert, t, b); err != nil {
			log.Printf("[WARN] %s: deploy to %s failed, will retry next cycle: %v", cert.Name, t.ID(), err)
			failed = append(failed, t.ID())
			errs = append(errs, fmt.Errorf("deploy to %s: %w", t.ID(), err))
			continue
		}
		res.Deployed = append(res.Deployed, t.ID())
	}
	res.Failed = failed
	if err := r.Store.SetPending(cert.Name, failed); err != nil {
		errs = append(errs, fmt.Errorf("failed to update pending targets: %w", err))
	}
	res.Err = errors.Join(append([]error{res.Err}, errs...)...)
}

// probe returns the earliest expiry across the probe targets of the certificate.
func (r *Rotator) probe(ctx context.Context, cert config.Certificate) (time.Time, error) {
	var earliest time.Time
	for _, target := range cert.ProbeTargets {
		notAfter, err := r.Prober.NotAfter(ctx, target)
		if err != nil {
			return time.Time{}, fmt.Errorf("failed to probe %s, not renewing blindly: %w", target, err)
		}
		log.Printf("[DEBUG] %s: %s serves a certificate valid until %s", cert.Name, target, notAfter.Format(time.RFC3339))
		if earliest.IsZero() || notAfter.Before(earliest) {
			earliest = notAfter
		}
	}
	return earliest, nil
}

// verify probes again after a deploy and fails if the probe still sees an expiring certificate.
func (r *Rotator) verify(ctx context.Context, cert config.Certificate, threshold int) error {
	notAfter, err := r.probe(ctx, cert)
	if err != nil {
		return fmt.Errorf("verify after deploy: %w", err)
	}
	if days := bundle.DaysLeft(notAfter, r.now()); days <= threshold {
		return fmt.Errorf("verify after deploy: probe still shows %d days left", days)
	}
	log.Printf("[INFO] %s: verified, probe sees the new certificate valid until %s", cert.Name, notAfter.Format(time.DateOnly))
	return nil
}

func (r *Rotator) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func targetIDs(targets []config.Target) []string {
	ids := make([]string, 0, len(targets))
	for _, t := range targets {
		ids = append(ids, t.ID())
	}
	return ids
}
