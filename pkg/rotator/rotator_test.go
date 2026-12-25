package rotator

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	log "github.com/go-pkgz/lgr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/acme"
	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/history"
	"github.com/sanekmihailow/proberotator/pkg/rotator/mocks"
	"github.com/sanekmihailow/proberotator/pkg/store"
)

var now = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func testCert(renewBefore *int) config.Certificate {
	return config.Certificate{
		Name: "example", Domains: []string{"example.com"}, DNSProvider: "selectel", RenewBeforeDays: renewBefore,
		ProbeTargets: []string{"example.com:443", "www.example.com:443"},
		Targets:      []config.Target{{Host: "web1"}, {Host: "web2"}},
	}
}

func testBundle(t *testing.T, notAfter time.Time) bundle.Bundle {
	t.Helper()
	cert, key, err := bundle.SelfSigned([]string{"example.com"}, notAfter)
	require.NoError(t, err)
	b, err := bundle.New("example", []string{"example.com"}, cert, key, nil)
	require.NoError(t, err)
	return b
}

// env wires mocks with an in-memory store of a single certificate.
type env struct {
	prober   *mocks.ProberMock
	issuer   *mocks.IssuerMock
	deployer *mocks.DeployerMock
	store    *mocks.StoreMock

	stored  *bundle.Bundle
	meta    store.Meta
	pending [][]string // every SetPending call
}

func newEnv(t *testing.T, probeDays map[string]int, issueErr error, failDeploy map[string]bool) *env {
	t.Helper()
	e := &env{}
	e.prober = &mocks.ProberMock{NotAfterFunc: func(_ context.Context, target string) (time.Time, error) {
		days, ok := probeDays[target]
		if !ok {
			return time.Time{}, errors.New("probe down")
		}
		return now.AddDate(0, 0, days), nil
	}}
	e.issuer = &mocks.IssuerMock{IssueFunc: func(_ context.Context, req acme.Request) (bundle.Bundle, error) {
		if issueErr != nil {
			return bundle.Bundle{}, issueErr
		}
		return testBundle(t, now.AddDate(0, 0, 90)), nil
	}}
	e.deployer = &mocks.DeployerMock{DeployFunc: func(_ context.Context, _ config.Certificate, target config.Target, _ bundle.Bundle) (bool, error) {
		if failDeploy[target.ID()] {
			return false, errors.New("ssh refused")
		}
		return target.Transport != config.TransportAgent, nil
	}}
	e.store = &mocks.StoreMock{
		LoadFunc: func(string) (bundle.Bundle, store.Meta, error) {
			if e.stored == nil {
				return bundle.Bundle{}, store.Meta{}, store.ErrNotFound
			}
			return *e.stored, e.meta, nil
		},
		SaveFunc: func(b bundle.Bundle, issuedAt time.Time, pending []string) error {
			e.stored = &b
			e.meta = store.Meta{Domains: b.Domains, NotAfter: b.NotAfter, Fingerprint: b.Fingerprint, IssuedAt: issuedAt, Pending: pending}
			return nil
		},
		SetPendingFunc: func(_ string, pending []string) error {
			e.meta.Pending = pending
			e.pending = append(e.pending, pending)
			return nil
		},
	}
	return e
}

func (e *env) rotator(cert config.Certificate) *Rotator {
	return &Rotator{Certificates: []config.Certificate{cert}, RenewBeforeDays: 30,
		Prober: e.prober, Issuer: e.issuer, Deployer: e.deployer, Store: e.store, Now: func() time.Time { return now },
		VerifyDelay: time.Millisecond}
}

func (e *env) deployedTo() []string {
	calls := e.deployer.DeployCalls()
	ids := make([]string, 0, len(calls))
	for _, c := range calls {
		ids = append(ids, c.Target.ID())
	}
	return ids
}

func TestRotator_Trigger(t *testing.T) {
	own := 14
	tbl := []struct {
		name        string
		renewBefore *int
		probeDays   map[string]int
		wantAction  string
		wantDays    int
		wantIssue   bool
		wantErr     string
	}{
		{name: "above global threshold", probeDays: map[string]int{"example.com:443": 31, "www.example.com:443": 60},
			wantAction: ActionNone, wantDays: 31},
		{name: "equal to global threshold issues", probeDays: map[string]int{"example.com:443": 30, "www.example.com:443": 60},
			wantAction: ActionIssued, wantDays: 30, wantIssue: true},
		{name: "earliest target counts", probeDays: map[string]int{"example.com:443": 80, "www.example.com:443": 5},
			wantAction: ActionIssued, wantDays: 5, wantIssue: true},
		{name: "own threshold wins over global", renewBefore: &own, probeDays: map[string]int{"example.com:443": 20, "www.example.com:443": 20},
			wantAction: ActionNone, wantDays: 20},
		{name: "own threshold reached", renewBefore: &own, probeDays: map[string]int{"example.com:443": 14, "www.example.com:443": 20},
			wantAction: ActionIssued, wantDays: 14, wantIssue: true},
		{name: "expired issues", probeDays: map[string]int{"example.com:443": -3, "www.example.com:443": -3},
			wantAction: ActionIssued, wantDays: -3, wantIssue: true},
		{name: "probe failure never issues", probeDays: map[string]int{"example.com:443": 1},
			wantAction: ActionNone, wantErr: "not renewing blindly"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, tt.probeDays, nil, nil)
			results, err := e.rotator(testCert(tt.renewBefore)).Run(t.Context())
			require.Len(t, results, 1)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.wantDays, results[0].DaysLeft)
			}
			assert.Equal(t, tt.wantAction, results[0].Action)
			assert.Equal(t, tt.wantIssue, len(e.issuer.IssueCalls()) == 1)
			if !tt.wantIssue {
				assert.Empty(t, e.deployer.DeployCalls())
				return
			}
			assert.Equal(t, acme.Request{Name: "example", Domains: []string{"example.com"}, Provider: "selectel"}, e.issuer.IssueCalls()[0].Req)
			assert.Equal(t, []string{"web1", "web2"}, e.deployedTo())
			assert.Empty(t, e.meta.Pending)
		})
	}
}

func TestRotator_IssueFailureDeploysNothing(t *testing.T) {
	e := newEnv(t, map[string]int{"example.com:443": 3, "www.example.com:443": 3}, errors.New("rate limited"), nil)
	results, err := e.rotator(testCert(nil)).Run(t.Context())
	require.ErrorContains(t, err, "failed to issue: rate limited")
	assert.Empty(t, e.deployer.DeployCalls())
	assert.Empty(t, e.store.SaveCalls())
	assert.Equal(t, ActionFailed, results[0].Action)
}

func TestRotator_FailedDeployStaysPendingAndIsRetried(t *testing.T) {
	probe := map[string]int{"example.com:443": 3, "www.example.com:443": 3}
	e := newEnv(t, probe, nil, map[string]bool{"web2": true})
	r := e.rotator(testCert(nil))

	results, err := r.Run(t.Context())
	require.ErrorContains(t, err, "deploy to web2: ssh refused")
	assert.Equal(t, ActionIssued, results[0].Action)
	assert.Equal(t, []string{"web1"}, results[0].Deployed)
	assert.Equal(t, []string{"web2"}, results[0].Failed)
	assert.Equal(t, []string{"web1", "web2"}, e.store.SaveCalls()[0].Pending, "saved as pending for all targets before deploy")
	assert.Equal(t, []string{"web2"}, e.meta.Pending)

	// next cycle: web2 is back, web1 now serves the new cert and the probe sees it
	e.deployer.DeployFunc = func(context.Context, config.Certificate, config.Target, bundle.Bundle) (bool, error) {
		return true, nil
	}
	probe["example.com:443"], probe["www.example.com:443"] = 90, 90
	before := len(e.deployer.DeployCalls())

	results, err = r.Run(t.Context())
	require.NoError(t, err)
	assert.Len(t, e.issuer.IssueCalls(), 1, "pending deploy never reissues")
	assert.Equal(t, []string{"web2"}, e.deployedTo()[before:])
	assert.Equal(t, ActionNone, results[0].Action)
	assert.Empty(t, e.meta.Pending)
}

func TestRotator_StoredCertNewerThanServed(t *testing.T) {
	tbl := []struct {
		name       string
		storedDays int // stored certificate expires in
		wantAction string
	}{
		{name: "fresh stored cert is redeployed", storedDays: 80, wantAction: ActionRedeployed},
		{name: "short-lived stored cert newer than served is redeployed", storedDays: 6, wantAction: ActionRedeployed},
		{name: "stored cert is the served one, issue", storedDays: 3, wantAction: ActionIssued},
		{name: "stored cert older than served, issue", storedDays: 1, wantAction: ActionIssued},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, map[string]int{"example.com:443": 3, "www.example.com:443": 3}, nil, nil)
			stored := testBundle(t, now.AddDate(0, 0, tt.storedDays))
			e.stored, e.meta = &stored, store.Meta{Domains: stored.Domains, NotAfter: stored.NotAfter}

			results, err := e.rotator(testCert(nil)).Run(t.Context())
			require.NoError(t, err)
			assert.Equal(t, tt.wantAction, results[0].Action)
			assert.Equal(t, []string{"web1", "web2"}, e.deployedTo())
			if tt.wantAction == ActionRedeployed {
				assert.Empty(t, e.issuer.IssueCalls())
				assert.Equal(t, stored.Fingerprint, e.deployer.DeployCalls()[0].B.Fingerprint)
				return
			}
			assert.Len(t, e.issuer.IssueCalls(), 1)
		})
	}
}

func TestRotator_TargetIsTriedOncePerCycle(t *testing.T) {
	tbl := []struct {
		name        string
		pending     []string
		fail        map[string]bool
		wantTried   []string
		wantPending []string
		wantAction  string
	}{
		{name: "all delivered, the probe is too early", pending: []string{"web1", "web2"}, wantTried: []string{"web1", "web2"},
			wantAction: ActionNone},
		{name: "all failed", pending: []string{"web1", "web2"}, fail: map[string]bool{"web1": true, "web2": true},
			wantTried: []string{"web1", "web2"}, wantPending: []string{"web1", "web2"}, wantAction: ActionNone},
		{name: "the other target is redeployed, the failure is kept", pending: []string{"web2"}, fail: map[string]bool{"web2": true},
			wantTried: []string{"web2", "web1"}, wantPending: []string{"web2"}, wantAction: ActionRedeployed},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, map[string]int{"example.com:443": 3, "www.example.com:443": 3}, nil, tt.fail)
			stored := testBundle(t, now.AddDate(0, 0, 80))
			e.stored, e.meta = &stored, store.Meta{Domains: stored.Domains, NotAfter: stored.NotAfter, Pending: tt.pending}

			results, err := e.rotator(testCert(nil)).Run(t.Context())
			assert.Equal(t, len(tt.fail) > 0, err != nil)
			assert.Equal(t, tt.wantTried, e.deployedTo())
			assert.Equal(t, tt.wantPending, e.meta.Pending)
			assert.Equal(t, tt.wantPending, results[0].Failed)
			assert.Equal(t, tt.wantAction, results[0].Action)
			assert.Empty(t, e.issuer.IssueCalls())
		})
	}
}

func TestRotator_WarnsAboutOlderServedCert(t *testing.T) {
	tbl := []struct {
		name       string
		storedDays int
		wantWarn   bool
	}{
		{name: "older certificate is back", storedDays: 80, wantWarn: true},
		{name: "stored certificate is served", storedDays: 40},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			log.Setup(log.Out(&logs), log.Err(&logs))
			t.Cleanup(func() { log.Setup() })
			e := newEnv(t, map[string]int{"example.com:443": 40, "www.example.com:443": 40}, nil, nil)
			stored := testBundle(t, now.AddDate(0, 0, tt.storedDays))
			e.stored, e.meta = &stored, store.Meta{Domains: stored.Domains, NotAfter: stored.NotAfter}

			_, err := e.rotator(testCert(nil)).Run(t.Context())
			require.NoError(t, err)
			assert.Equal(t, tt.wantWarn, strings.Contains(logs.String(), "the server has an older certificate than the stored one"))
			assert.Empty(t, e.deployedTo(), "only a warning")
		})
	}
}

func TestRotator_StoredCertForOtherDomainsIsIgnored(t *testing.T) {
	e := newEnv(t, map[string]int{"example.com:443": 3, "www.example.com:443": 3}, nil, nil)
	old := testBundle(t, now.AddDate(0, 0, 80))
	e.stored, e.meta = &old, store.Meta{Domains: []string{"old.example.com"}, NotAfter: old.NotAfter, Pending: []string{"web1"}}

	results, err := e.rotator(testCert(nil)).Run(t.Context())
	require.NoError(t, err)
	assert.Equal(t, ActionIssued, results[0].Action, "domains changed, the stored cert doesn't count")
	assert.Len(t, e.issuer.IssueCalls(), 1)
	assert.Equal(t, []string{"web1", "web2"}, e.deployedTo(), "old pending deploy is not done")
}

func TestRotator_DryRunChangesNothing(t *testing.T) {
	e := newEnv(t, map[string]int{"example.com:443": 3, "www.example.com:443": 3}, nil, nil)
	r := e.rotator(testCert(nil))
	r.DryRun = true

	results, err := r.Run(t.Context())
	require.NoError(t, err)
	assert.Equal(t, ActionDryRun, results[0].Action)
	assert.Empty(t, e.issuer.IssueCalls())
	assert.Empty(t, e.deployer.DeployCalls())
	assert.Empty(t, e.store.SaveCalls())
	assert.Empty(t, e.store.SetPendingCalls())
}

func TestRotator_Force(t *testing.T) {
	e := newEnv(t, map[string]int{"example.com:443": 80, "www.example.com:443": 80}, nil, nil)
	r := e.rotator(testCert(nil))
	r.Force = true

	results, err := r.Run(t.Context())
	require.NoError(t, err)
	assert.Equal(t, ActionIssued, results[0].Action)
	assert.Len(t, e.issuer.IssueCalls(), 1)
}

func TestRotator_Verify(t *testing.T) {
	tbl := []struct {
		name         string
		oldProbes    int // probes answered with the old certificate, two of them before the issue
		wantErr      string
		wantProbeCnt int
	}{
		{name: "probe sees new cert", oldProbes: 2, wantProbeCnt: 4},
		{name: "service reloads slowly", oldProbes: 6, wantProbeCnt: 8},
		{name: "probe still sees old cert", oldProbes: 100, wantErr: "probe still shows 3 days left", wantProbeCnt: 12},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, nil, nil, nil)
			e.prober.NotAfterFunc = func(context.Context, string) (time.Time, error) {
				if len(e.prober.NotAfterCalls()) <= tt.oldProbes {
					return now.AddDate(0, 0, 3), nil
				}
				return now.AddDate(0, 0, 90), nil
			}
			cert := testCert(nil)
			cert.Verify = true

			_, err := e.rotator(cert).Run(t.Context())
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Len(t, e.prober.NotAfterCalls(), tt.wantProbeCnt)
		})
	}
}

func TestRotator_OneFailureDoesNotStopOthers(t *testing.T) {
	e := newEnv(t, map[string]int{"example.com:443": 3, "www.example.com:443": 3}, nil, nil)
	broken := testCert(nil)
	broken.Name, broken.ProbeTargets = "broken", []string{"down:443"}
	r := e.rotator(broken)
	r.Certificates = append(r.Certificates, testCert(nil))

	results, err := r.Run(t.Context())
	require.ErrorContains(t, err, "broken: failed to probe down:443")
	require.Len(t, results, 2)
	assert.Equal(t, ActionIssued, results[1].Action)
}

func TestRotator_DNSAccount(t *testing.T) {
	dns := config.DNS{DefaultProvider: "selectelv2", Accounts: map[string]config.DNSAccount{
		"cf-client": {Provider: "cloudflare", Env: map[string]string{"CF_DNS_API_TOKEN": "CF_CLIENT_TOKEN"}}}}
	cert := testCert(nil)
	cert.DNSProvider, cert.DNSAccount = "", "cf-client"

	t.Run("account settings reach the issuer", func(t *testing.T) {
		t.Setenv("CF_CLIENT_TOKEN", "client-token")
		e := newEnv(t, map[string]int{"example.com:443": 3, "www.example.com:443": 3}, nil, nil)
		r := e.rotator(cert)
		r.DNS = dns
		_, err := r.Run(t.Context())
		require.NoError(t, err)
		require.Len(t, e.issuer.IssueCalls(), 1)
		req := e.issuer.IssueCalls()[0].Req
		assert.Equal(t, "cloudflare", req.Provider)
		assert.Equal(t, "cf-client", req.Account)
		assert.Equal(t, map[string]string{"CF_DNS_API_TOKEN": "client-token"}, req.Env)
	})

	t.Run("empty account secret issues nothing", func(t *testing.T) {
		t.Setenv("CF_CLIENT_TOKEN", "")
		e := newEnv(t, map[string]int{"example.com:443": 3, "www.example.com:443": 3}, nil, nil)
		r := e.rotator(cert)
		r.DNS = dns
		results, err := r.Run(t.Context())
		require.ErrorContains(t, err, "dns account cf-client: empty env vars")
		assert.Equal(t, ActionFailed, results[0].Action)
		assert.Empty(t, e.issuer.IssueCalls())
		assert.Empty(t, e.deployer.DeployCalls())
	})
}

func TestRotator_History(t *testing.T) {
	probe3 := map[string]int{"example.com:443": 3, "www.example.com:443": 3}
	withHistory := func(r *Rotator) *[]history.Event {
		var events []history.Event
		r.History = &mocks.HistoryMock{RecordFunc: func(ev ...history.Event) error {
			events = append(events, ev...)
			return nil
		}}
		return &events
	}
	actions := func(events []history.Event) []string {
		res := make([]string, 0, len(events))
		for _, e := range events {
			res = append(res, e.Action+":"+e.Target)
		}
		return res
	}

	t.Run("issue and deploys, one target failing", func(t *testing.T) {
		e := newEnv(t, probe3, nil, map[string]bool{"web2": true})
		r := e.rotator(testCert(nil))
		events := withHistory(r)
		_, _ = r.Run(t.Context())
		assert.Equal(t, []string{"issued:", "deployed:web1", "deploy_failed:web2"}, actions(*events))
		issued := (*events)[0]
		assert.Equal(t, 3, *issued.DaysLeft)
		assert.Equal(t, "selectel", issued.Provider)
		assert.Equal(t, e.stored.Fingerprint, issued.Fingerprint)
		assert.Equal(t, "ssh refused", (*events)[2].Error)
	})

	t.Run("failed issue", func(t *testing.T) {
		e := newEnv(t, probe3, errors.New("rate limited"), nil)
		r := e.rotator(testCert(nil))
		events := withHistory(r)
		_, _ = r.Run(t.Context())
		require.Equal(t, []string{"issue_failed:"}, actions(*events))
		assert.Contains(t, (*events)[0].Error, "rate limited")
	})

	t.Run("redeploy of a newer stored certificate", func(t *testing.T) {
		e := newEnv(t, probe3, nil, nil)
		fresh := testBundle(t, now.AddDate(0, 0, 80))
		e.stored, e.meta = &fresh, store.Meta{Domains: fresh.Domains, NotAfter: fresh.NotAfter}
		r := e.rotator(testCert(nil))
		events := withHistory(r)
		_, _ = r.Run(t.Context())
		assert.Equal(t, []string{"redeployed:", "deployed:web1", "deployed:web2"}, actions(*events))
	})

	t.Run("a target that already has the certificate is not recorded", func(t *testing.T) {
		e := newEnv(t, probe3, nil, nil)
		fresh := testBundle(t, now.AddDate(0, 0, 80))
		e.stored, e.meta = &fresh, store.Meta{Domains: fresh.Domains, NotAfter: fresh.NotAfter}
		e.deployer.DeployFunc = func(_ context.Context, _ config.Certificate, target config.Target, _ bundle.Bundle) (bool, error) {
			return target.ID() == "web2", nil // web1 has it already
		}
		r := e.rotator(testCert(nil))
		events := withHistory(r)
		_, _ = r.Run(t.Context())
		assert.Equal(t, []string{"redeployed:", "deployed:web2"}, actions(*events))
	})

	t.Run("agent target is recorded by the daemon, not here", func(t *testing.T) {
		e := newEnv(t, probe3, nil, nil)
		cert := testCert(nil)
		cert.Targets = append(cert.Targets, config.Target{Transport: config.TransportAgent, AgentID: "k8s"})
		r := e.rotator(cert)
		events := withHistory(r)
		_, _ = r.Run(t.Context())
		assert.Equal(t, []string{"issued:", "deployed:web1", "deployed:web2"}, actions(*events))
	})

	t.Run("nothing to do and dry run record nothing", func(t *testing.T) {
		e := newEnv(t, map[string]int{"example.com:443": 60, "www.example.com:443": 60}, nil, nil)
		r := e.rotator(testCert(nil))
		events := withHistory(r)
		_, _ = r.Run(t.Context())
		e2 := newEnv(t, probe3, nil, nil)
		r2 := e2.rotator(testCert(nil))
		r2.DryRun = true
		r2.History = r.History
		_, _ = r2.Run(t.Context())
		assert.Empty(t, *events)
	})

	t.Run("a failing history doesn't fail the cycle", func(t *testing.T) {
		e := newEnv(t, probe3, nil, nil)
		r := e.rotator(testCert(nil))
		r.History = &mocks.HistoryMock{RecordFunc: func(...history.Event) error { return errors.New("disk full") }}
		results, err := r.Run(t.Context())
		require.NoError(t, err)
		assert.Equal(t, ActionIssued, results[0].Action)
	})
}
