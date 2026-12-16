package metrics

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistry_WriteTo(t *testing.T) {
	r := New()
	r.Describe("proberotator_cert_days_left", "gauge", "days left as seen by the probe")
	r.Describe("proberotator_issues_total", "counter", "certificate issues")
	r.Describe("proberotator_empty", "gauge", "never set")

	r.Set("proberotator_cert_days_left", 42, "name", "b")
	r.Set("proberotator_cert_days_left", -1.5, "name", "a")
	r.Add("proberotator_issues_total", 1, "name", "a", "result", "success")
	r.Add("proberotator_issues_total", 2, "name", "a", "result", "success")
	r.Set("proberotator_last_cycle_timestamp_seconds", 1765890000)
	r.Set("proberotator_cert_days_left", 1, "name", `we"ird\name`)

	var sb strings.Builder
	_, err := r.WriteTo(&sb)
	require.NoError(t, err)
	assert.Equal(t, `# HELP proberotator_cert_days_left days left as seen by the probe
# TYPE proberotator_cert_days_left gauge
proberotator_cert_days_left{name="a"} -1.5
proberotator_cert_days_left{name="b"} 42
proberotator_cert_days_left{name="we\"ird\\name"} 1
# HELP proberotator_issues_total certificate issues
# TYPE proberotator_issues_total counter
proberotator_issues_total{name="a",result="success"} 3
# HELP proberotator_last_cycle_timestamp_seconds proberotator_last_cycle_timestamp_seconds
# TYPE proberotator_last_cycle_timestamp_seconds untyped
proberotator_last_cycle_timestamp_seconds 1.76589e+09
`, sb.String())

	r.Reset("proberotator_cert_days_left")
	sb.Reset()
	_, err = r.WriteTo(&sb)
	require.NoError(t, err)
	assert.NotContains(t, sb.String(), "cert_days_left")
}
