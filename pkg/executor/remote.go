package executor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	log "github.com/go-pkgz/lgr"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// RemoteParams describes how to reach a host over ssh.
type RemoteParams struct {
	Host                  string // host or host:port, port 22 by default
	User                  string
	KeyFile               string // private key, ssh-agent from SSH_AUTH_SOCK is used when empty
	KeyPassphrase         string
	KnownHosts            string // known_hosts file, ~/.ssh/known_hosts by default
	InsecureIgnoreHostKey bool   // skip host key verification, for test stands only
	Timeout               time.Duration
}

// Remote runs commands on a remote host over ssh and writes files over sftp. Not thread-safe.
type Remote struct {
	addr   string
	client *ssh.Client
	sftp   *sftp.Client
}

// Connect opens an ssh connection with an sftp session to the host.
func Connect(ctx context.Context, p RemoteParams) (*Remote, error) {
	if p.User == "" {
		return nil, errors.New("ssh user is required")
	}
	auth, err := authMethods(p)
	if err != nil {
		return nil, err
	}
	hostKeyCallback, err := hostKeyCallback(p)
	if err != nil {
		return nil, err
	}
	if p.Timeout == 0 {
		p.Timeout = 30 * time.Second
	}
	addr := p.Host
	if _, _, splitErr := net.SplitHostPort(addr); splitErr != nil {
		addr = net.JoinHostPort(addr, "22")
	}

	dialer := net.Dialer{Timeout: p.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to dial %s: %w", addr, err)
	}
	cfg := &ssh.ClientConfig{User: p.User, Auth: auth, HostKeyCallback: hostKeyCallback, Timeout: p.Timeout}
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("failed ssh handshake with %s: %w", addr, err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	sc, err := sftp.NewClient(client)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("failed to start sftp on %s: %w", addr, err)
	}
	log.Printf("[DEBUG] ssh: connected to %s as %s", addr, p.User)
	return &Remote{addr: addr, client: client, sftp: sc}, nil
}

// Run executes cmd in a new ssh session. On ctx cancellation it signals the command, closes
// the session and returns right away: closing alone doesn't unblock a running command.
func (r *Remote) Run(ctx context.Context, cmd string) (string, error) {
	sess, err := r.client.NewSession()
	if err != nil {
		return "", fmt.Errorf("failed to open ssh session: %w", err)
	}
	defer sess.Close()
	log.Printf("[DEBUG] ssh %s: %s", r.addr, cmd)

	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, runErr := sess.CombinedOutput(cmd)
		done <- result{out: out, err: runErr}
	}()

	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		return "", fmt.Errorf("failed to run %q: %w", cmd, ctx.Err())
	case res := <-done:
		if res.err != nil {
			return string(res.out), fmt.Errorf("failed to run %q: %w: %s", cmd, res.err, strings.TrimSpace(string(res.out)))
		}
		return string(res.out), nil
	}
}

// WriteFile writes data to path over sftp, setting mode before any data is written.
func (r *Remote) WriteFile(_ context.Context, path string, data []byte, mode os.FileMode) error {
	log.Printf("[DEBUG] sftp %s: write %s, %d bytes, mode %o", r.addr, path, len(data), mode)
	f, err := r.sftp.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("failed to open %s over sftp: %w", path, err)
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to chmod %s over sftp: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to write %s over sftp: %w", path, err)
	}
	return f.Close()
}

// Close closes the sftp session and the ssh connection.
func (r *Remote) Close() error {
	return errors.Join(r.sftp.Close(), r.client.Close())
}

func authMethods(p RemoteParams) ([]ssh.AuthMethod, error) {
	if p.KeyFile == "" {
		return agentAuth()
	}
	data, err := os.ReadFile(expandHome(p.KeyFile))
	if err != nil {
		return nil, fmt.Errorf("failed to read ssh key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	if p.KeyPassphrase != "" {
		signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(p.KeyPassphrase))
	}
	if err != nil {
		return nil, fmt.Errorf("failed to parse ssh key %s: %w", p.KeyFile, err)
	}
	return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
}

func agentAuth() ([]ssh.AuthMethod, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, errors.New("no ssh key_file set and SSH_AUTH_SOCK is empty")
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to ssh-agent: %w", err)
	}
	return []ssh.AuthMethod{ssh.PublicKeysCallback(agent.NewClient(conn).Signers)}, nil
}

func hostKeyCallback(p RemoteParams) (ssh.HostKeyCallback, error) {
	if p.InsecureIgnoreHostKey {
		return ssh.InsecureIgnoreHostKey(), nil //nolint:gosec // explicit opt-in for test stands
	}
	path := p.KnownHosts
	if path == "" {
		path = "~/.ssh/known_hosts"
	}
	cb, err := knownhosts.New(expandHome(path))
	if err != nil {
		return nil, fmt.Errorf("failed to load known_hosts %s: %w", path, err)
	}
	return cb, nil
}

func expandHome(path string) string {
	if !strings.HasPrefix(path, "~/") {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	return filepath.Join(home, path[2:])
}
