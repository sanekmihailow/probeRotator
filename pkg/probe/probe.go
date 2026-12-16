// Package probe reads the expiry time of the certificate served at a target, either from
// blackbox_exporter directly (/probe) or from prometheus that scrapes blackbox_exporter.
package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"time"

	"github.com/go-pkgz/repeater/v2"
)

// ErrNoExpiry means the source answered, but has no certificate expiry for the target.
// It is final and not retried: the probe did not reach tls, or prometheus has no series.
var ErrNoExpiry = errors.New("no certificate expiry for target")

const (
	defaultTimeout    = 15 * time.Second
	defaultAttempts   = 3
	defaultRetryDelay = time.Second
	maxBodySize       = 4 << 20
)

// Retry controls how a failed request to the source is repeated.
type Retry struct {
	Attempts int           // total attempts, 3 by default
	Delay    time.Duration // initial backoff delay, 1s by default
}

func (r Retry) do(ctx context.Context, fn func() error) error {
	attempts, delay := r.Attempts, r.Delay
	if attempts <= 0 {
		attempts = defaultAttempts
	}
	if delay <= 0 {
		delay = defaultRetryDelay
	}
	return repeater.NewBackoff(attempts, delay).Do(ctx, fn, ErrNoExpiry, context.Canceled, context.DeadlineExceeded)
}

// get performs a GET request and returns the body of a 200 response.
func get(ctx context.Context, client *http.Client, url string, header http.Header) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("failed to make request: %w", err)
	}
	maps.Copy(req.Header, header)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	return body, nil
}

// unixTime converts a float unix timestamp in seconds to time.Time.
func unixTime(ts float64) (time.Time, error) {
	if math.IsNaN(ts) || math.IsInf(ts, 0) || ts <= 0 {
		return time.Time{}, fmt.Errorf("invalid expiry timestamp %v", ts)
	}
	sec, frac := math.Modf(ts)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC(), nil
}

func httpClient(c *http.Client, timeout time.Duration) *http.Client {
	if c != nil {
		return c
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &http.Client{Timeout: timeout}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
