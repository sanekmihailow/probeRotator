package executor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/sanekmihailow/proberotator/internal/sshtest"
)

func TestRemote(t *testing.T) {
	srv := sshtest.Start(t)
	params := RemoteParams{Host: srv.Addr, User: srv.User, KeyFile: srv.KeyFile, KnownHosts: srv.KnownHosts}
	r, err := Connect(t.Context(), params)
	require.NoError(t, err)
	defer r.Close()

	t.Run("run", func(t *testing.T) {
		out, err := r.Run(t.Context(), "whoami")
		require.NoError(t, err)
		assert.Equal(t, "deploy\n", out)
	})

	t.Run("run error has output", func(t *testing.T) {
		out, err := r.Run(t.Context(), "echo boom >&2; exit 3")
		require.ErrorContains(t, err, "boom")
		assert.Equal(t, "boom\n", out)
	})

	t.Run("write file sets mode", func(t *testing.T) {
		require.NoError(t, r.WriteFile(t.Context(), "/tmp/secret.pem", []byte("key"), 0o600))
		out, err := r.Run(t.Context(), "stat -c %a /tmp/secret.pem && cat /tmp/secret.pem")
		require.NoError(t, err)
		assert.Equal(t, "600\nkey", out)
	})

	t.Run("context cancel stops a command", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := r.Run(ctx, "sleep 30")
		require.Error(t, err)
		assert.Less(t, time.Since(start), 10*time.Second)
	})

	t.Run("sudo works without password", func(t *testing.T) {
		out, err := r.Run(t.Context(), "sudo -n id -u")
		require.NoError(t, err)
		assert.Equal(t, "0\n", out)
	})
}

func TestRemote_HostKeyChecks(t *testing.T) {
	srv := sshtest.Start(t)

	t.Run("unknown host key is rejected", func(t *testing.T) {
		empty := filepath.Join(t.TempDir(), "known_hosts")
		require.NoError(t, os.WriteFile(empty, nil, 0o600))
		_, err := Connect(t.Context(), RemoteParams{Host: srv.Addr, User: srv.User, KeyFile: srv.KeyFile, KnownHosts: empty})
		require.ErrorContains(t, err, "key is unknown")
	})

	t.Run("insecure ignore host key connects", func(t *testing.T) {
		r, err := Connect(t.Context(), RemoteParams{Host: srv.Addr, User: srv.User, KeyFile: srv.KeyFile, InsecureIgnoreHostKey: true})
		require.NoError(t, err)
		require.NoError(t, r.Close())
	})

	t.Run("wrong user key", func(t *testing.T) {
		other := sshtest.Start(t) // its key is not authorized on srv
		_, err := Connect(t.Context(), RemoteParams{Host: srv.Addr, User: srv.User, KeyFile: other.KeyFile, KnownHosts: srv.KnownHosts})
		require.ErrorContains(t, err, "unable to authenticate")
	})
}

func TestConnect_ParamErrors(t *testing.T) {
	tbl := []struct {
		name    string
		params  RemoteParams
		wantErr string
	}{
		{name: "no user", params: RemoteParams{Host: "h"}, wantErr: "ssh user is required"},
		{name: "missing key file", params: RemoteParams{Host: "h", User: "u", KeyFile: "/nope"}, wantErr: "failed to read ssh key"},
		{name: "missing known_hosts", params: RemoteParams{Host: "h", User: "u", KeyFile: writeKey(t), KnownHosts: "/nope"},
			wantErr: "failed to load known_hosts"},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Connect(t.Context(), tt.params)
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func writeKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "id")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(block), 0o600))
	return path
}
