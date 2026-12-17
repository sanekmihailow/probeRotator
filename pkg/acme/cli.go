package acme

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
)

//go:generate moq -out mocks/commander.go -pkg mocks -skip-ensure -fmt goimports . Commander

// Commander runs an external command and returns its combined output. A nil env inherits the
// environment of proberotator.
type Commander interface {
	Run(ctx context.Context, env []string, name string, args ...string) ([]byte, error)
}

// ExecCommander runs commands with os/exec.
type ExecCommander struct{}

// Run executes the command and returns its combined output.
func (ExecCommander) Run(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // binary and args come from the operator
	cmd.Env = env
	return cmd.CombinedOutput()
}

// CLI obtains certificates by running the lego v5 binary installed next to proberotator.
// It is the default issuer and supports every dns provider lego has.
//
// lego keeps its account and certificates in Path, certificates are named after the
// certificate name from the config (lego --cert.name).
type CLI struct {
	Binary                  string // lego binary, "lego" from PATH when empty
	Path                    string // lego --path
	Email                   string
	Directory               string // acme directory url
	KeyType                 string // ec256, ec384, rsa2048 or rsa4096
	Resolvers               []string
	DisablePropagationCheck bool
	Debug                   bool // lego --log.level debug, its output is logged at debug level

	Commander Commander // ExecCommander when nil
}

// Issue runs "lego run" for the request and reads the certificate lego wrote.
// proberotator has already decided the certificate is due, so lego's own renewal logic is
// overridden: --renew-force issues even when lego thinks the certificate is fresh, and
// --no-random-sleep skips the random pause lego adds before automated renewals.
func (c *CLI) Issue(ctx context.Context, req Request) (bundle.Bundle, error) {
	if len(req.Domains) == 0 {
		return bundle.Bundle{}, errors.New("no domains to issue")
	}
	args := []string{"run", "--path", c.Path, "--email", c.Email, "--accept-tos", "--server", c.Directory,
		"--key-type", strings.ToUpper(c.KeyType), "--cert.name", req.Name, "--dns", req.Provider,
		"--renew-force", "--no-random-sleep", "--force-cert-domains"}
	for _, r := range c.Resolvers {
		args = append(args, "--dns.resolvers", r)
	}
	if c.DisablePropagationCheck {
		args = append(args, "--dns.propagation.wait", "1s") // replaces all propagation checks with a fixed wait
	}
	for _, d := range req.Domains {
		args = append(args, "--domains", d)
	}
	if c.Debug {
		args = append([]string{"--log.level", "debug"}, args...) // a global option goes before the command
	}
	env, err := c.accountEnv(ctx, req)
	if err != nil {
		return bundle.Bundle{}, err
	}
	log.Printf("[DEBUG] %s %s", c.binary(), strings.Join(args, " "))

	log.Printf("[INFO] issuing certificate %s for %s via lego %s%s", req.Name, strings.Join(req.Domains, ","), req.Provider,
		accountNote(req.Account))
	out, err := c.commander().Run(ctx, env, c.binary(), args...)
	log.Printf("[DEBUG] lego output:\n%s", out)
	if err != nil {
		return bundle.Bundle{}, fmt.Errorf("lego failed for %s: %w: %s", req.Name, err, lastLines(out, 5))
	}

	base := filepath.Join(c.Path, "certificates", filepath.Base(req.Name))
	cert, err := os.ReadFile(base + ".crt") //nolint:gosec // path inside lego storage
	if err != nil {
		return bundle.Bundle{}, fmt.Errorf("failed to read certificate written by lego: %w", err)
	}
	key, err := os.ReadFile(base + ".key") //nolint:gosec // path inside lego storage
	if err != nil {
		return bundle.Bundle{}, fmt.Errorf("failed to read key written by lego: %w", err)
	}
	issuer, err := os.ReadFile(base + ".issuer.crt") //nolint:gosec // path inside lego storage
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return bundle.Bundle{}, fmt.Errorf("failed to read issuer written by lego: %w", err)
	}
	b, err := bundle.New(req.Name, req.Domains, cert, key, issuer)
	if err != nil {
		return bundle.Bundle{}, fmt.Errorf("lego wrote a bad certificate for %s: %w", req.Name, err)
	}
	log.Printf("[INFO] issued certificate %s, valid until %s", req.Name, b.NotAfter.Format("2006-01-02"))
	return b, nil
}

var credentialRe = regexp.MustCompile(`^\s+- "([A-Z0-9_]+)":`)

var versionRe = regexp.MustCompile(`lego version v?(\d+)\.(\d+)\.(\d+)`)

// CheckVersion fails when the lego binary is missing or older than v5: v5 moved the flags
// after the command and named certificates by --cert.name.
func (c *CLI) CheckVersion(ctx context.Context) error {
	out, err := c.commander().Run(ctx, nil, c.binary(), "--version")
	if err != nil {
		var execErr *exec.Error
		if errors.As(err, &execErr) || errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("lego binary %q not found, install lego v5 or set PROBEROTATOR_LEGO: %w", c.binary(), err)
		}
		return fmt.Errorf("failed to get lego version: %w: %s", err, lastLines(out, 1))
	}
	m := versionRe.FindStringSubmatch(string(out))
	if m == nil {
		return fmt.Errorf("can't parse lego version from %q", strings.TrimSpace(string(out)))
	}
	if major, _ := strconv.Atoi(m[1]); major < 5 {
		return fmt.Errorf("lego %s.%s.%s is too old, v5 or newer is required", m[1], m[2], m[3])
	}
	return nil
}

// CheckProvider fails when lego doesn't know the provider, or when the provider lists
// credentials and none of them is set. Providers accept alternative credential sets
// (token or email with key, plus aliases), so one set variable is enough to pass. With a
// dns account, env holds its settings and the global environment doesn't count.
func (c *CLI) CheckProvider(ctx context.Context, name string, env map[string]string) error {
	creds, _, err := c.providerVars(ctx, name)
	if err != nil {
		return err
	}
	if len(creds) == 0 {
		return nil
	}
	lookup := os.Getenv
	if env != nil {
		lookup = func(k string) string { return env[k] }
	}
	for _, v := range creds {
		if lookup(v) != "" {
			return nil
		}
	}
	return fmt.Errorf("dns provider %s: none of its credentials is set: %s", name, strings.Join(creds, ", "))
}

// providerVars returns the credential variables and every variable (credentials and
// additional configuration) lego lists for a provider in "lego dnshelp".
func (c *CLI) providerVars(ctx context.Context, name string) (creds, all []string, err error) {
	out, err := c.commander().Run(ctx, nil, c.binary(), "dnshelp", "--code", name)
	if err != nil {
		return nil, nil, fmt.Errorf("dns provider %q is not supported by lego: %s", name, lastLines(out, 1))
	}
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "Credentials:"):
			section = "creds"
		case strings.HasPrefix(line, "Additional Configuration:"):
			section = "extra"
		case strings.TrimSpace(line) == "":
			section = ""
		case section != "":
			m := credentialRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			all = append(all, m[1])
			if section == "creds" {
				creds = append(creds, m[1])
			}
		}
	}
	return creds, all, nil
}

// accountEnv builds the environment of lego for a dns account: the provider's own variables
// are removed from the inherited environment and the account's settings are added, so a
// global token never mixes with the account's key. nil without an account.
func (c *CLI) accountEnv(ctx context.Context, req Request) ([]string, error) {
	if req.Env == nil {
		return nil, nil
	}
	_, all, err := c.providerVars(ctx, req.Provider)
	if err != nil {
		return nil, err
	}
	env := make([]string, 0, len(os.Environ())+len(req.Env))
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if slices.Contains(all, k) {
			continue
		}
		if _, ok := req.Env[k]; ok {
			continue
		}
		env = append(env, kv)
	}
	for _, k := range slices.Sorted(maps.Keys(req.Env)) {
		env = append(env, k+"="+req.Env[k])
	}
	return env, nil
}

func accountNote(account string) string {
	if account == "" {
		return ""
	}
	return ", dns account " + account
}

func (c *CLI) binary() string {
	if c.Binary == "" {
		return "lego"
	}
	return c.Binary
}

func (c *CLI) commander() Commander {
	if c.Commander == nil {
		return ExecCommander{}
	}
	return c.Commander
}

func lastLines(out []byte, n int) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}
