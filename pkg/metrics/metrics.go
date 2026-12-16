// Package metrics keeps proberotator's gauges and counters and renders them in the
// prometheus text exposition format, without the prometheus client library.
package metrics

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Registry is a thread-safe set of metric families.
type Registry struct {
	mu       sync.Mutex
	families map[string]*family
}

type family struct {
	help, kind string
	series     map[string]float64 // rendered labels -> value
}

// New makes an empty registry.
func New() *Registry {
	return &Registry{families: map[string]*family{}}
}

// Describe declares a metric family, kind is "gauge" or "counter".
func (r *Registry) Describe(name, kind, help string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.families[name]; !ok {
		r.families[name] = &family{help: help, kind: kind, series: map[string]float64{}}
	}
}

// Set sets a gauge, labels go as name, value pairs.
func (r *Registry) Set(name string, value float64, labels ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.family(name).series[renderLabels(labels)] = value
}

// Add increments a counter, labels go as name, value pairs.
func (r *Registry) Add(name string, delta float64, labels ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.family(name).series[renderLabels(labels)] += delta
}

// Reset drops all series of a family, used before a gauge is refilled from scratch.
func (r *Registry) Reset(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.family(name).series)
}

// WriteTo renders all families sorted by name, series sorted by labels.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var sb strings.Builder
	for _, name := range slices.Sorted(maps.Keys(r.families)) {
		f := r.families[name]
		if len(f.series) == 0 {
			continue
		}
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s %s\n", name, f.help, name, f.kind)
		for _, labels := range slices.Sorted(maps.Keys(f.series)) {
			fmt.Fprintf(&sb, "%s%s %s\n", name, labels, strconv.FormatFloat(f.series[labels], 'g', -1, 64))
		}
	}
	n, err := io.WriteString(w, sb.String())
	return int64(n), err
}

// family returns a family, making an undescribed one as untyped; the caller holds the lock.
func (r *Registry) family(name string) *family {
	f, ok := r.families[name]
	if !ok {
		f = &family{help: name, kind: "untyped", series: map[string]float64{}}
		r.families[name] = f
	}
	return f
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func renderLabels(kv []string) string {
	if len(kv) == 0 {
		return ""
	}
	parts := make([]string, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		parts = append(parts, kv[i]+`="`+labelEscaper.Replace(kv[i+1])+`"`)
	}
	return "{" + strings.Join(parts, ",") + "}"
}
