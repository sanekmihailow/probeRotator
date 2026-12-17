package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/sanekmihailow/proberotator/pkg/history"
)

// historyCmd prints the history of issues and deploys kept in the storage.
type historyCmd struct {
	storageOpts

	Cert  string `long:"cert" description:"only this certificate"`
	Since string `long:"since" description:"only events since a time: 30d, 12h or 2026-12-01"`
	Limit int    `long:"limit" default:"50" description:"only the last n events, 0 for all"`
	JSON  bool   `long:"json" description:"one json object per line, as stored"`

	out io.Writer
	now func() time.Time
}

func (c *historyCmd) run(_ context.Context) error {
	if c.out == nil {
		c.out = os.Stdout
	}
	if c.now == nil {
		c.now = time.Now
	}
	since, err := parseSince(c.Since, c.now())
	if err != nil {
		return err
	}
	events, err := history.New(c.Storage).Read(history.Filter{Cert: c.Cert, Since: since, Limit: c.Limit})
	if err != nil {
		return err
	}
	if c.JSON {
		enc := json.NewEncoder(c.out)
		for _, e := range events {
			if err := enc.Encode(e); err != nil {
				return fmt.Errorf("failed to write event: %w", err)
			}
		}
		return nil
	}

	tw := tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "TIME\tCERTIFICATE\tACTION\tTARGET\tNOT AFTER\tDETAILS")
	for _, e := range events {
		notAfter := "-"
		if !e.NotAfter.IsZero() {
			notAfter = e.NotAfter.Format(time.DateOnly)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.Time.Local().Format("2006-01-02 15:04:05"), e.Cert, e.Action,
			dash(e.Target), notAfter, details(e))
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("failed to write history: %w", err)
	}
	return nil
}

// details joins the optional fields of an event.
func details(e history.Event) string {
	var parts []string
	if e.DaysLeft != nil {
		parts = append(parts, fmt.Sprintf("was %d days left", *e.DaysLeft))
	}
	if e.Provider != "" {
		dns := "dns " + e.Provider
		if e.Account != "" {
			dns += " (account " + e.Account + ")"
		}
		parts = append(parts, dns)
	}
	if e.Fingerprint != "" {
		parts = append(parts, "fingerprint "+shortFingerprint(e.Fingerprint))
	}
	if e.Error != "" {
		parts = append(parts, "error: "+e.Error)
	}
	return dash(strings.Join(parts, ", "))
}

// parseSince accepts days (30d), a go duration (12h) or a date (2026-12-01); empty means all.
func parseSince(v string, now time.Time) (time.Time, error) {
	switch {
	case v == "":
		return time.Time{}, nil
	case strings.HasSuffix(v, "d"):
		days, err := strconv.Atoi(strings.TrimSuffix(v, "d"))
		if err == nil && days >= 0 {
			return now.AddDate(0, 0, -days), nil
		}
	default:
		if d, err := time.ParseDuration(v); err == nil && d >= 0 {
			return now.Add(-d), nil
		}
		if t, err := time.ParseInLocation(time.DateOnly, v, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("--since %q is not 30d, 12h or 2026-12-01", v)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func shortFingerprint(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}
