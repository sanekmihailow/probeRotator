// Package deliver brings issued certificates to targets: pushes them over ssh, or leaves
// them for the agent running on the target to pull.
package deliver

import (
	"context"
	"fmt"
	"os"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/config"
	"github.com/sanekmihailow/proberotator/pkg/executor"
	"github.com/sanekmihailow/proberotator/pkg/integration"
)

//go:generate moq -out mocks/remote_executor.go -pkg mocks -skip-ensure -fmt goimports . RemoteExecutor

// RemoteExecutor is a connection to a target host.
type RemoteExecutor interface {
	integration.Executor
	Close() error
}

// Pusher deploys certificates to ssh targets. Agent targets need no push: the agent pulls
// the certificate from the rotator's api, so they succeed right away.
type Pusher struct {
	// Connect opens a connection to a host, executor.Connect when nil.
	Connect func(ctx context.Context, p executor.RemoteParams) (RemoteExecutor, error)
}

// Deploy delivers b to target and installs it with the target's integration. changed is false
// when the target already had the certificate, and for an agent target, which pulls it itself.
func (p *Pusher) Deploy(ctx context.Context, cert config.Certificate, target config.Target, b bundle.Bundle) (bool, error) {
	if target.Transport == config.TransportAgent {
		log.Printf("[INFO] %s: %s will pull fingerprint %s from the rotator", cert.Name, target.ID(), shortFP(b.Fingerprint))
		return false, nil
	}
	integ, err := integration.New(target.Config)
	if err != nil {
		return false, err
	}
	params := executor.RemoteParams{
		Host:                  target.Host,
		User:                  target.User,
		KeyFile:               target.KeyFile,
		KnownHosts:            target.KnownHosts,
		InsecureIgnoreHostKey: target.InsecureIgnoreHostKey,
	}
	if target.KeyPassphraseEnv != "" {
		params.KeyPassphrase = os.Getenv(target.KeyPassphraseEnv)
	}
	connect := p.Connect
	if connect == nil {
		connect = func(ctx context.Context, rp executor.RemoteParams) (RemoteExecutor, error) {
			return executor.Connect(ctx, rp)
		}
	}
	ex, err := connect(ctx, params)
	if err != nil {
		return false, err
	}
	defer func() {
		if closeErr := ex.Close(); closeErr != nil {
			log.Printf("[WARN] %s: failed to close connection to %s: %v", cert.Name, target.ID(), closeErr)
		}
	}()

	changed, err := integ.Deploy(ctx, ex, b)
	if err != nil {
		return false, fmt.Errorf("%s on %s: %w", target.Type, target.ID(), err)
	}
	if !changed {
		log.Printf("[INFO] %s: %s already has fingerprint %s", cert.Name, target.ID(), shortFP(b.Fingerprint))
	}
	return changed, nil
}

func shortFP(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}
