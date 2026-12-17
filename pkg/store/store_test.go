package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
)

func TestStore_SaveLoad(t *testing.T) {
	s, err := New(t.TempDir())
	require.NoError(t, err)
	b := testBundle(t, "example")
	issuedAt := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	require.NoError(t, s.Save(b, issuedAt, []string{"web1", "agent:web2"}))

	got, meta, err := s.Load("example")
	require.NoError(t, err)
	assert.Equal(t, b.Cert, got.Cert)
	assert.Equal(t, b.Key, got.Key)
	assert.Equal(t, b.Fingerprint, got.Fingerprint)
	assert.Equal(t, []string{"example.com"}, got.Domains)
	assert.Equal(t, issuedAt, meta.IssuedAt)
	assert.Equal(t, []string{"web1", "agent:web2"}, meta.Pending)
	assert.True(t, meta.NotAfter.Equal(b.NotAfter))

	st, err := os.Stat(filepath.Join(s.Dir(), "certs", "example", fileKey))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "key must be private")
}

func TestStore_SetPending(t *testing.T) {
	s, err := New(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, s.Save(testBundle(t, "example"), time.Now(), []string{"web1", "web2"}))

	require.NoError(t, s.SetPending("example", []string{"web2"}))
	_, meta, err := s.Load("example")
	require.NoError(t, err)
	assert.Equal(t, []string{"web2"}, meta.Pending)

	require.NoError(t, s.SetPending("example", nil))
	_, meta, err = s.Load("example")
	require.NoError(t, err)
	assert.Empty(t, meta.Pending)

	require.ErrorIs(t, s.SetPending("missing", nil), ErrNotFound)
}

func TestStore_LoadErrors(t *testing.T) {
	s, err := New(t.TempDir())
	require.NoError(t, err)

	t.Run("not found", func(t *testing.T) {
		_, _, err := s.Load("missing")
		require.ErrorIs(t, err, ErrNotFound)
	})

	t.Run("inconsistent after interrupted save", func(t *testing.T) {
		require.NoError(t, s.Save(testBundle(t, "half"), time.Now(), nil))
		other := testBundle(t, "half")
		require.NoError(t, writeAtomic(filepath.Join(s.Dir(), "certs", "half", fileFullchain), other.Cert, 0o644))
		_, _, err := s.Load("half")
		require.ErrorContains(t, err, "inconsistent store entry half")
	})

	for _, name := range []string{"", "..", "../etc", "a/b"} {
		t.Run("invalid name "+name, func(t *testing.T) {
			_, _, err := s.Load(name)
			require.ErrorContains(t, err, "invalid certificate name")
		})
	}
}

func TestStore_Lock(t *testing.T) {
	dir := t.TempDir()
	first, err := New(dir)
	require.NoError(t, err)
	second, err := New(dir)
	require.NoError(t, err)

	require.NoError(t, first.Lock())
	require.ErrorIs(t, second.Lock(), ErrLocked)
	require.NoError(t, first.Unlock())
	require.NoError(t, second.Lock())
	require.NoError(t, second.Unlock())
	require.NoError(t, second.Unlock(), "unlock without lock is a no-op")
}

func testBundle(t *testing.T, name string) bundle.Bundle {
	t.Helper()
	cert, key, err := bundle.SelfSigned([]string{"example.com"}, time.Now().Add(90*24*time.Hour))
	require.NoError(t, err)
	b, err := bundle.New(name, []string{"example.com"}, cert, key, cert)
	require.NoError(t, err)
	return b
}
