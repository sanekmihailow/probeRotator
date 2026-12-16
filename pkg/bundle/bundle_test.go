package bundle

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew(t *testing.T) {
	notAfter := time.Now().Add(90 * 24 * time.Hour).Truncate(time.Second)
	cert, key, err := SelfSigned([]string{"example.com"}, notAfter)
	require.NoError(t, err)

	t.Run("valid", func(t *testing.T) {
		b, err := New("example", []string{"example.com"}, cert, key, nil)
		require.NoError(t, err)
		assert.True(t, b.NotAfter.Equal(notAfter), "got %v, want %v", b.NotAfter, notAfter)
		assert.Len(t, b.Fingerprint, 64)
		fp, err := Fingerprint(cert)
		require.NoError(t, err)
		assert.Equal(t, b.Fingerprint, fp)
	})

	t.Run("bad cert", func(t *testing.T) {
		_, err := New("example", nil, []byte("junk"), key, nil)
		require.Error(t, err)
	})

	t.Run("no key", func(t *testing.T) {
		_, err := New("example", nil, cert, nil, nil)
		require.Error(t, err)
	})
}

func TestDaysLeft(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	tbl := []struct {
		name  string
		shift time.Duration
		want  int
	}{
		{name: "30 days", shift: 30 * 24 * time.Hour, want: 30},
		{name: "one second short of 30 days", shift: 30*24*time.Hour - time.Second, want: 29},
		{name: "half a day", shift: 12 * time.Hour, want: 0},
		{name: "expires now", shift: 0, want: 0},
		{name: "expired an hour ago", shift: -time.Hour, want: -1},
		{name: "expired a day ago", shift: -24 * time.Hour, want: -1},
		{name: "expired 25 hours ago", shift: -25 * time.Hour, want: -2},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, DaysLeft(now.Add(tt.shift), now))
		})
	}
}

func TestSameDomains(t *testing.T) {
	tbl := []struct {
		name string
		a, b []string
		want bool
	}{
		{name: "order and case ignored", a: []string{"a.com", "*.a.com"}, b: []string{"*.A.com", "a.com"}, want: true},
		{name: "duplicates ignored", a: []string{"a.com", "a.com"}, b: []string{"a.com"}, want: true},
		{name: "extra domain", a: []string{"a.com"}, b: []string{"a.com", "b.com"}, want: false},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, SameDomains(tt.a, tt.b))
		})
	}
}
