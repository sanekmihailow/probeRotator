// Package history keeps a log of what proberotator changed: issued certificates, deploys to
// targets, failures and agent fetches, one json object per line in an append-only file.
package history

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// event actions
const (
	ActionIssued       = "issued"        // a new certificate from the ca
	ActionIssueFailed  = "issue_failed"  // the ca or the dns provider failed, nothing deployed
	ActionDeployed     = "deployed"      // installed on a target
	ActionDeployFailed = "deploy_failed" // the target stays pending, retried next cycle
	ActionRedeployed   = "redeployed"    // a stored certificate newer than the served one was deployed again
	ActionAgentFetched = "agent_fetched" // an agent downloaded the certificate from the daemon
)

// Event is one change. Fields that don't apply to the action stay empty.
type Event struct {
	Time        time.Time `json:"time"`
	Cert        string    `json:"cert"`
	Action      string    `json:"action"`
	Target      string    `json:"target,omitempty"`      // target id for deploys and agent fetches
	Fingerprint string    `json:"fingerprint,omitempty"` // leaf sha256 of the certificate involved
	NotAfter    time.Time `json:"not_after,omitzero"`    // expiry of the certificate involved
	DaysLeft    *int      `json:"days_left,omitempty"`   // days left on the served certificate before the action
	Provider    string    `json:"provider,omitempty"`    // dns provider of an issue
	Account     string    `json:"account,omitempty"`     // dns account of an issue
	Error       string    `json:"error,omitempty"`
}

// Log appends events to a file. Safe for concurrent use.
type Log struct {
	path string
	mu   sync.Mutex
}

// New returns a log writing to <dir>/history.jsonl.
func New(dir string) *Log {
	return &Log{path: filepath.Join(dir, "history.jsonl")}
}

// Path returns the file of the log.
func (l *Log) Path() string { return l.path }

// Record appends events, setting Time when it is empty. Each event is one write of one line,
// so a crash never leaves half an event in the middle of the file.
func (l *Log) Record(events ...Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) //nolint:gosec // path inside storage
	if err != nil {
		return fmt.Errorf("failed to open history: %w", err)
	}
	var errs []error
	for _, e := range events {
		if e.Time.IsZero() {
			e.Time = time.Now()
		}
		e.Time = e.Time.UTC().Truncate(time.Second)
		line, err := json.Marshal(e)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to encode event: %w", err))
			continue
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			errs = append(errs, fmt.Errorf("failed to write history: %w", err))
		}
	}
	errs = append(errs, f.Close())
	return errors.Join(errs...)
}

// Filter selects events in Read.
type Filter struct {
	Cert  string    // only this certificate when set
	Since time.Time // only events at or after this time when set
	Limit int       // only the last Limit events when positive
}

// Read returns the events of the log matching the filter, oldest first. A missing file is an
// empty history; a line that doesn't parse is skipped.
func (l *Log) Read(f Filter) ([]Event, error) {
	file, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to open history: %w", err)
	}
	defer file.Close()

	var res []Event
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		if f.Cert != "" && e.Cert != f.Cert {
			continue
		}
		if !f.Since.IsZero() && e.Time.Before(f.Since) {
			continue
		}
		res = append(res, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("failed to read history: %w", err)
	}
	if f.Limit > 0 && len(res) > f.Limit {
		res = res[len(res)-f.Limit:]
	}
	return res, nil
}
