package history

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLog_RecordRead(t *testing.T) {
	l := New(t.TempDir())
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	days := 3
	require.NoError(t, l.Record(
		Event{Time: t0, Cert: "a", Action: ActionIssued, Fingerprint: "fp1", NotAfter: t0.AddDate(0, 0, 90), DaysLeft: &days,
			Provider: "cloudflare", Account: "cf-client"},
		Event{Time: t0.Add(time.Minute), Cert: "a", Action: ActionDeployed, Target: "web1", Fingerprint: "fp1"},
	))
	require.NoError(t, l.Record(Event{Time: t0.AddDate(0, 0, 10), Cert: "b", Action: ActionDeployFailed, Target: "web2",
		Error: "ssh refused"}))

	st, err := os.Stat(l.Path())
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	tbl := []struct {
		name    string
		filter  Filter
		actions []string
	}{
		{name: "all, oldest first", actions: []string{ActionIssued, ActionDeployed, ActionDeployFailed}},
		{name: "one certificate", filter: Filter{Cert: "a"}, actions: []string{ActionIssued, ActionDeployed}},
		{name: "since", filter: Filter{Since: t0.AddDate(0, 0, 1)}, actions: []string{ActionDeployFailed}},
		{name: "last n", filter: Filter{Limit: 2}, actions: []string{ActionDeployed, ActionDeployFailed}},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			events, err := l.Read(tt.filter)
			require.NoError(t, err)
			got := make([]string, 0, len(events))
			for _, e := range events {
				got = append(got, e.Action)
			}
			assert.Equal(t, tt.actions, got)
		})
	}

	events, err := l.Read(Filter{Cert: "a", Limit: 1})
	require.NoError(t, err)
	require.Len(t, events, 1)
	issued, err := l.Read(Filter{Cert: "a"})
	require.NoError(t, err)
	assert.Equal(t, 3, *issued[0].DaysLeft)
	assert.Equal(t, "cf-client", issued[0].Account)
	assert.True(t, issued[0].NotAfter.Equal(t0.AddDate(0, 0, 90)))
}

func TestLog_ReadMissingAndBrokenLines(t *testing.T) {
	l := New(t.TempDir())
	events, err := l.Read(Filter{})
	require.NoError(t, err)
	assert.Empty(t, events, "no file is an empty history")

	require.NoError(t, l.Record(Event{Cert: "a", Action: ActionIssued}))
	f, err := os.OpenFile(l.Path(), os.O_WRONLY|os.O_APPEND, 0o600)
	require.NoError(t, err)
	_, err = f.WriteString("{broken\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	require.NoError(t, l.Record(Event{Cert: "a", Action: ActionDeployed}))

	events, err = l.Read(Filter{})
	require.NoError(t, err)
	assert.Len(t, events, 2, "a broken line is skipped")
	assert.False(t, events[0].Time.IsZero(), "time is set on record")
}

func TestLog_ConcurrentRecords(t *testing.T) {
	l := New(t.TempDir())
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			assert.NoError(t, l.Record(Event{Cert: filepath.Base(t.Name()), Action: ActionAgentFetched, Target: string(rune('a' + i))}))
		})
	}
	wg.Wait()
	events, err := l.Read(Filter{})
	require.NoError(t, err)
	assert.Len(t, events, 20, "every concurrent event is a whole line")
}
