package probe

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	log "github.com/go-pkgz/lgr"
)

// blackbox metrics used by the prober
const (
	metricSuccess = "probe_success"
	metricExpiry  = "probe_ssl_earliest_cert_expiry"
)

// Blackbox reads certificate expiry from blackbox_exporter's /probe endpoint.
//
// probe_ssl_earliest_cert_expiry is reported only when the tls handshake succeeded, so an
// already expired certificate is invisible to a module that verifies certificates. Use a
// module with tls_config.insecure_skip_verify: true to keep seeing expired certificates.
type Blackbox struct {
	URL     string // base url of blackbox_exporter, e.g. http://blackbox:9115
	Module  string // blackbox module, e.g. http_2xx
	Timeout time.Duration
	Retry   Retry
	Client  *http.Client // optional, made from Timeout when nil
}

// NotAfter returns the earliest expiry of the certificate chain served at target.
// A failed probe (probe_success 0) still counts when it reports the expiry, e.g. an http
// 503 from a server with a fine certificate. For a "host:port:ip" target see ParseTarget.
func (b *Blackbox) NotAfter(ctx context.Context, target string) (time.Time, error) {
	timeout := b.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	parsed, err := ParseTarget(target)
	if err != nil {
		return time.Time{}, err
	}
	q := url.Values{"module": {b.Module}, "target": {parsed.Address}}
	if parsed.Hostname != "" {
		q.Set("hostname", parsed.Hostname) // sni for tcp modules, blackbox_exporter 0.24+
	}
	probeURL := strings.TrimRight(b.URL, "/") + "/probe?" + q.Encode()
	// blackbox derives the probe timeout from this header, prometheus sends it on scrapes
	header := http.Header{"X-Prometheus-Scrape-Timeout-Seconds": {strconv.FormatFloat(timeout.Seconds(), 'f', -1, 64)}}
	client := httpClient(b.Client, timeout+5*time.Second)

	var notAfter time.Time
	err = b.Retry.do(ctx, func() error {
		body, err := get(ctx, client, probeURL, header)
		if err != nil {
			return fmt.Errorf("failed to probe %s via blackbox: %w", target, err)
		}
		metrics := parseMetrics(body)
		expiry, ok := metrics[metricExpiry]
		if !ok {
			return fmt.Errorf("%w %s: blackbox module %q returned %s=%v without %s "+
				"(server down, or the certificate fails verification: use a module with insecure_skip_verify)",
				ErrNoExpiry, target, b.Module, metricSuccess, metrics[metricSuccess], metricExpiry)
		}
		log.Printf("[DEBUG] blackbox %s module %s: %s=%v %s=%v", target, b.Module, metricSuccess, metrics[metricSuccess],
			metricExpiry, expiry)
		if names := foreignNames(body, parsed.Hostname); parsed.Hostname != "" && names != "" {
			log.Printf("[WARN] %s: the server answered with a certificate for %s, not for %s: check the address, the server "+
				"config, and that blackbox_exporter is 0.24 or newer", target, names, parsed.Hostname)
		}
		notAfter, err = unixTime(expiry)
		return err
	})
	if err != nil {
		return time.Time{}, err
	}
	return notAfter, nil
}

// parseMetrics extracts values of unlabeled samples from the prometheus text format.
// Labeled samples are skipped: the metrics used here are reported without labels.
func parseMetrics(body []byte) map[string]float64 {
	res := map[string]float64{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.Contains(fields[0], "{") {
			continue
		}
		val, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			continue
		}
		res[fields[0]] = val
	}
	return res
}
