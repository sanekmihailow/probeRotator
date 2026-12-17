// Package history keeps a log of what proberotator changed: issued certificates, deploys to
// targets, failures and agent fetches, one json object per line in an append-only file that
// is rotated by size: history.jsonl is the current file, history-<utc time>.jsonl the old ones.
package history

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"gopkg.in/natefinch/lumberjack.v2"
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

// default rotation of the history file
const (
	DefaultMaxSizeMB = 10
	DefaultMaxFiles  = 10
)

// Rotation limits the history files: the current file is rotated when it would grow over
// MaxSizeMB, at most MaxFiles rotated files are kept. Zero values take the defaults.
type Rotation struct {
	MaxSizeMB int
	MaxFiles  int
}

// Log appends events to a file. Safe for concurrent use.
type Log struct {
	path string
	mu   sync.Mutex
	w    *lumberjack.Logger
}

// New returns a log writing to <dir>/history.jsonl with the default rotation.
func New(dir string) *Log {
	return NewWithRotation(dir, Rotation{})
}

// NewWithRotation returns a log writing to <dir>/history.jsonl, rotated by size.
func NewWithRotation(dir string, r Rotation) *Log {
	if r.MaxSizeMB <= 0 {
		r.MaxSizeMB = DefaultMaxSizeMB
	}
	if r.MaxFiles <= 0 {
		r.MaxFiles = DefaultMaxFiles
	}
	path := filepath.Join(dir, "history.jsonl")
	return &Log{path: path, w: &lumberjack.Logger{Filename: path, MaxSize: r.MaxSizeMB, MaxBackups: r.MaxFiles}}
}

// Path returns the file of the log.
func (l *Log) Path() string { return l.path }

// Record appends events, setting Time when it is empty. Each event is one write of one line,
// so a crash never leaves half an event, and rotation never splits one.
func (l *Log) Record(events ...Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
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
		if _, err := l.w.Write(append(line, '\n')); err != nil {
			errs = append(errs, fmt.Errorf("failed to write history: %w", err))
		}
	}
	// the file is closed after every record: the history is written rarely, and an open file
	// would keep a rotated-away file alive for a long running daemon
	errs = append(errs, l.w.Close())
	return errors.Join(errs...)
}

// Filter selects events in Read.
type Filter struct {
	Cert  string    // only this certificate when set
	Since time.Time // only events at or after this time when set
	Limit int       // only the last Limit events when positive
}

// Files returns the history files, oldest first: the rotated ones by their time, then the
// current one.
func (l *Log) Files() ([]string, error) {
	rotated, err := filepath.Glob(filepath.Join(filepath.Dir(l.path), "history-*.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("failed to list history files: %w", err)
	}
	slices.Sort(rotated) // utc timestamps in the names sort in time order
	if _, err := os.Stat(l.path); err == nil {
		rotated = append(rotated, l.path)
	}
	return rotated, nil
}

// Read returns the events of every history file matching the filter, oldest first. No files
// is an empty history; a line that doesn't parse is skipped.
func (l *Log) Read(f Filter) ([]Event, error) {
	files, err := l.Files()
	if err != nil {
		return nil, err
	}
	var res []Event
	for _, name := range files {
		events, err := readFile(name, f)
		if err != nil {
			return nil, err
		}
		res = append(res, events...)
	}
	if f.Limit > 0 && len(res) > f.Limit {
		res = res[len(res)-f.Limit:]
	}
	return res, nil
}

func readFile(name string, f Filter) ([]Event, error) {
	file, err := os.Open(name) //nolint:gosec // path inside storage
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil // rotated away between listing and opening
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
		return nil, fmt.Errorf("failed to read history %s: %w", name, err)
	}
	return res, nil
}
