package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	log "github.com/go-pkgz/lgr"
)

// DefaultPromQuery selects the earliest expiry of a target scraped through blackbox_exporter,
// %s is replaced by the target. Blackbox scrape configs usually relabel the target to instance.
const DefaultPromQuery = `min(probe_ssl_earliest_cert_expiry{instance="%s"})`

// Prometheus reads certificate expiry from prometheus that scrapes blackbox_exporter.
type Prometheus struct {
	URL     string // base url of prometheus, e.g. http://prometheus:9090
	Query   string // promql with %s for the target, DefaultPromQuery when empty
	Timeout time.Duration
	Retry   Retry
	Client  *http.Client // optional, made from Timeout when nil
}

type promResponse struct {
	Status    string `json:"status"`
	ErrorType string `json:"errorType"`
	Error     string `json:"error"`
	Data      struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Value [2]any `json:"value"` // [unix time, "value as string"]
		} `json:"result"`
	} `json:"data"`
}

// NotAfter returns the earliest certificate expiry known to prometheus for target.
func (p *Prometheus) NotAfter(ctx context.Context, target string) (time.Time, error) {
	query := p.Query
	if query == "" {
		query = DefaultPromQuery
	}
	query = strings.ReplaceAll(query, "%s", promEscape(target))
	queryURL := strings.TrimRight(p.URL, "/") + "/api/v1/query?" + url.Values{"query": {query}}.Encode()
	client := httpClient(p.Client, p.Timeout)

	var notAfter time.Time
	err := p.Retry.do(ctx, func() error {
		body, err := get(ctx, client, queryURL, nil)
		if err != nil {
			return fmt.Errorf("failed to query prometheus for %s: %w", target, err)
		}
		expiry, err := parsePromResponse(body)
		if err != nil {
			return fmt.Errorf("prometheus query %q: %w", query, err)
		}
		log.Printf("[DEBUG] prometheus query %q: %v", query, expiry)
		notAfter, err = unixTime(expiry)
		return err
	})
	if err != nil {
		return time.Time{}, err
	}
	return notAfter, nil
}

// parsePromResponse returns the smallest sample value of an instant vector response.
func parsePromResponse(body []byte) (float64, error) {
	var resp promResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return 0, fmt.Errorf("failed to decode response: %w", err)
	}
	if resp.Status != "success" {
		return 0, fmt.Errorf("query failed: %s: %s", resp.ErrorType, resp.Error)
	}
	if resp.Data.ResultType != "vector" {
		return 0, fmt.Errorf("unexpected result type %q, want vector", resp.Data.ResultType)
	}
	if len(resp.Data.Result) == 0 {
		return 0, ErrNoExpiry
	}
	minVal := 0.0
	for i, r := range resp.Data.Result {
		s, ok := r.Value[1].(string)
		if !ok {
			return 0, fmt.Errorf("unexpected sample value %v", r.Value[1])
		}
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, fmt.Errorf("failed to parse sample value %q: %w", s, err)
		}
		if i == 0 || v < minVal {
			minVal = v
		}
	}
	return minVal, nil
}

// promEscape escapes a value for a double-quoted promql string.
func promEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}
