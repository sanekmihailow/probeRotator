package executor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	log "github.com/go-pkgz/lgr"
)

// Local runs commands on the current host, used by the agent.
type Local struct{}

// Run executes cmd with "sh -c" and returns combined stdout and stderr.
func (Local) Run(ctx context.Context, cmd string) (string, error) {
	log.Printf("[DEBUG] local: %s", cmd)
	out, err := exec.CommandContext(ctx, "sh", "-c", cmd).CombinedOutput() //nolint:gosec // commands come from the operator's config
	if err != nil {
		return string(out), fmt.Errorf("failed to run %q: %w: %s", cmd, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// WriteFile writes data to path and sets mode, also for an existing file.
func (Local) WriteFile(_ context.Context, path string, data []byte, mode os.FileMode) error {
	if err := os.WriteFile(path, data, mode); err != nil {
		return fmt.Errorf("failed to write %s: %w", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("failed to chmod %s: %w", path, err)
	}
	return nil
}

// Close does nothing, Local holds no connection.
func (Local) Close() error { return nil }
