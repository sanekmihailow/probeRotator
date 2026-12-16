// Package sshtest starts an openssh server in a container for tests.
package sshtest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Image is the openssh server image, also published as lscr.io/linuxserver/openssh-server.
const Image = "linuxserver/openssh-server:latest"

// Server is a running ssh server with a user that has passwordless sudo.
type Server struct {
	Addr       string // host:port
	User       string
	KeyFile    string // private key of the user
	KnownHosts string // known_hosts file with the server's host key
}

// Start runs the server, skipping the test under -short. The container is removed at cleanup.
func Start(t *testing.T) Server {
	t.Helper()
	if testing.Short() {
		t.Skip("container test")
	}
	ctx := t.Context()
	dir := t.TempDir()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	keyFile := filepath.Join(dir, "id_ed25519")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600))
	sshPub, err := ssh.NewPublicKey(pub)
	require.NoError(t, err)

	c, err := testcontainers.Run(ctx, Image,
		testcontainers.WithEnv(map[string]string{
			"PUBLIC_KEY": string(ssh.MarshalAuthorizedKey(sshPub)), "USER_NAME": "deploy",
			"SUDO_ACCESS": "true", "PASSWORD_ACCESS": "false", "PUID": "1000", "PGID": "1000",
		}),
		testcontainers.WithExposedPorts("2222/tcp"),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("2222/tcp").WithStartupTimeout(2*time.Minute)),
	)
	testcontainers.CleanupContainer(t, c)
	require.NoError(t, err)

	addr, err := c.PortEndpoint(ctx, "2222/tcp", "")
	require.NoError(t, err)
	srv := Server{Addr: addr, User: "deploy", KeyFile: keyFile, KnownHosts: filepath.Join(dir, "known_hosts")}
	hostKey := waitHostKey(ctx, t, srv, ssh.PublicKeys(mustSigner(t, priv)))
	line := knownhosts.Line([]string{knownhosts.Normalize(addr)}, hostKey)
	require.NoError(t, os.WriteFile(srv.KnownHosts, []byte(line+"\n"), 0o600))
	return srv
}

// waitHostKey logs in until sshd accepts the key (s6 starts sshd before it installs the
// user's authorized key) and returns the server's host key.
func waitHostKey(ctx context.Context, t *testing.T, srv Server, auth ssh.AuthMethod) ssh.PublicKey {
	t.Helper()
	var hostKey ssh.PublicKey
	cfg := &ssh.ClientConfig{User: srv.User, Auth: []ssh.AuthMethod{auth}, Timeout: 5 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error { hostKey = key; return nil }}
	deadline := time.Now().Add(time.Minute)
	for {
		client, err := ssh.Dial("tcp", srv.Addr, cfg)
		if err == nil {
			_ = client.Close()
			return hostKey
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			require.NoError(t, err, "ssh server never accepted the key")
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func mustSigner(t *testing.T, priv ed25519.PrivateKey) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return s
}
