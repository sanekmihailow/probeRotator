package integration

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	log "github.com/go-pkgz/lgr"

	"github.com/itvolga/proberotator/pkg/bundle"
	"github.com/itvolga/proberotator/pkg/executor"
)

// NginxOptions describes where nginx expects the certificate and how to reload it.
type NginxOptions struct {
	CertPath  string `yaml:"cert_path"`  // full chain pem, used as ssl_certificate
	KeyPath   string `yaml:"key_path"`   // private key pem, used as ssl_certificate_key
	Owner     string `yaml:"owner"`      // "user" or "user:group" for installed files, optional
	Sudo      bool   `yaml:"sudo"`       // wrap privileged commands into "sudo -n"
	TestCmd   string `yaml:"test_cmd"`   // default "nginx -t"
	ReloadCmd string `yaml:"reload_cmd"` // default "systemctl reload nginx"
}

// Nginx installs certificates for nginx.
type Nginx struct {
	opts NginxOptions
}

// installFile is one file of the bundle on its way to the host.
type installFile struct {
	dst    string // live path used by nginx
	staged string // temp path written as the connecting user
	data   []byte
	mode   string
}

// NewNginx validates options and fills defaults.
func NewNginx(opts NginxOptions) (*Nginx, error) {
	if !path.IsAbs(opts.CertPath) || !path.IsAbs(opts.KeyPath) {
		return nil, errors.New("nginx: cert_path and key_path must be absolute paths")
	}
	if opts.CertPath == opts.KeyPath {
		return nil, errors.New("nginx: cert_path and key_path must differ")
	}
	if opts.TestCmd == "" {
		opts.TestCmd = "nginx -t"
	}
	if opts.ReloadCmd == "" {
		opts.ReloadCmd = "systemctl reload nginx"
	}
	return &Nginx{opts: opts}, nil
}

// Deploy installs the bundle with a backup, checks the nginx config, rolls back on failure
// and reloads nginx on success. It does nothing if the same certificate is already in place.
func (n *Nginx) Deploy(ctx context.Context, ex Executor, b bundle.Bundle) (bool, error) {
	if n.isCurrent(ctx, ex, b.Fingerprint) {
		log.Printf("[DEBUG] nginx: %s already has fingerprint %s", n.opts.CertPath, short(b.Fingerprint))
		return false, nil
	}

	tmp, err := ex.Run(ctx, "mktemp -d /tmp/proberotator.XXXXXX")
	if err != nil {
		return false, fmt.Errorf("failed to create staging dir: %w", err)
	}
	tmp = strings.TrimSpace(tmp)
	defer func() {
		if _, rmErr := ex.Run(context.WithoutCancel(ctx), "rm -rf "+executor.Quote(tmp)); rmErr != nil {
			log.Printf("[WARN] nginx: failed to remove staging dir %s: %v", tmp, rmErr)
		}
	}()

	files := []installFile{
		{dst: n.opts.CertPath, staged: tmp + "/cert.pem", data: b.Cert, mode: "0644"},
		{dst: n.opts.KeyPath, staged: tmp + "/key.pem", data: b.Key, mode: "0600"},
	}
	if err := n.stage(ctx, ex, files); err != nil {
		return false, err
	}
	hadBackup, err := n.swap(ctx, ex, files)
	if err != nil {
		return false, err
	}
	if _, err := n.run(ctx, ex, n.opts.TestCmd); err != nil {
		n.rollback(ctx, ex, hadBackup)
		return false, fmt.Errorf("nginx config test failed, rolled back: %w", err)
	}
	if _, err := n.run(ctx, ex, n.opts.ReloadCmd); err != nil {
		return false, fmt.Errorf("failed to reload nginx: %w", err)
	}
	log.Printf("[INFO] nginx: installed %s (fingerprint %s, valid until %s) and reloaded",
		n.opts.CertPath, short(b.Fingerprint), b.NotAfter.Format("2006-01-02"))
	return true, nil
}

// isCurrent reports whether cert_path already holds the certificate with this fingerprint.
func (n *Nginx) isCurrent(ctx context.Context, ex Executor, fingerprint string) bool {
	current, err := n.run(ctx, ex, "cat "+executor.Quote(n.opts.CertPath))
	if err != nil {
		return false
	}
	fp, err := bundle.Fingerprint([]byte(current))
	return err == nil && fp == fingerprint
}

// stage writes files to the staging dir and installs them next to the live ones as *.new,
// with the final owner and mode.
func (n *Nginx) stage(ctx context.Context, ex Executor, files []installFile) error {
	for _, f := range files {
		if err := ex.WriteFile(ctx, f.staged, f.data, 0o600); err != nil {
			return fmt.Errorf("failed to stage %s: %w", f.dst, err)
		}
		cmd := "install -D -m " + f.mode + n.ownerArgs() + " " + executor.Quote(f.staged) + " " + executor.Quote(f.dst+".new")
		if _, err := n.run(ctx, ex, cmd); err != nil {
			return fmt.Errorf("failed to install %s: %w", f.dst, err)
		}
	}
	return nil
}

// swap backs up live files to *.bak and moves *.new into place. It returns which files had
// a backup, so rollback knows whether to restore or to remove.
func (n *Nginx) swap(ctx context.Context, ex Executor, files []installFile) (map[string]bool, error) {
	hadBackup := map[string]bool{}
	for _, f := range files {
		q := executor.Quote(f.dst)
		out, err := n.run(ctx, ex, "if [ -f "+q+" ]; then cp -p "+q+" "+q+".bak && echo backup; fi")
		if err != nil {
			return nil, fmt.Errorf("failed to back up %s: %w", f.dst, err)
		}
		hadBackup[f.dst] = strings.Contains(out, "backup")
	}
	for _, f := range files {
		if _, err := n.run(ctx, ex, "mv -f "+executor.Quote(f.dst+".new")+" "+executor.Quote(f.dst)); err != nil {
			n.rollback(ctx, ex, hadBackup)
			return nil, fmt.Errorf("failed to move %s into place: %w", f.dst, err)
		}
	}
	return hadBackup, nil
}

// rollback restores backed up files and removes files that did not exist before.
func (n *Nginx) rollback(ctx context.Context, ex Executor, hadBackup map[string]bool) {
	ctx = context.WithoutCancel(ctx)
	for dst, had := range hadBackup {
		q := executor.Quote(dst)
		cmd := "rm -f " + q
		if had {
			cmd = "mv -f " + q + ".bak " + q
		}
		if _, err := n.run(ctx, ex, cmd); err != nil {
			log.Printf("[ERROR] nginx: failed to roll back %s: %v", dst, err)
		}
	}
}

// run executes cmd, through "sudo -n sh -c" when sudo is enabled.
func (n *Nginx) run(ctx context.Context, ex Executor, cmd string) (string, error) {
	if n.opts.Sudo {
		cmd = "sudo -n sh -c " + executor.Quote(cmd)
	}
	return ex.Run(ctx, cmd)
}

func (n *Nginx) ownerArgs() string {
	if n.opts.Owner == "" {
		return ""
	}
	user, group, _ := strings.Cut(n.opts.Owner, ":")
	args := " -o " + executor.Quote(user)
	if group != "" {
		args += " -g " + executor.Quote(group)
	}
	return args
}

func short(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}
