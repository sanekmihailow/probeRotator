# proberotator development guide

## Project overview

**proberotator** renews TLS certificates automatically:

1. blackbox_exporter (queried directly via `/probe`, or through Prometheus) reports how many days are left
2. when `days_left <= threshold`, a new certificate is issued with lego (library, dns-01: selectel, cloudflare, any lego provider by name)
3. only after a successful issue, proberotator delivers the certificate to servers and reloads the service

Delivery is push over ssh/sftp, or pull by an agent running on the target host. The same integration code serves both.
Integrations: nginx first; apache, caddy, traefik, tomcat, docker and kubernetes later.

Task and plan: `.md/TASK_0.md`, `.md/PLAN_0.md` (not committed).

## Architecture

```
cmd/proberotator/      cli (go-flags), one file per command; main.go maps the active command to command.run(ctx)
pkg/config/            yaml config, strict decoding (unknown keys fail), defaults, validation; agent.go for agent.yml
pkg/bundle/            Bundle (cert, key, not_after, fingerprint), Leaf, DaysLeft, SameDomains, SelfSigned for tests
pkg/executor/          Interface; Local (agent) and Remote (ssh + sftp, known_hosts required unless explicitly disabled)
pkg/integration/       Interface{Deploy}; Executor consumer interface + mocks/; nginx.go
pkg/probe/             Blackbox (/probe, text format) and Prometheus (/api/v1/query); retries via repeater, ErrNoExpiry is final
pkg/store/             <dir>/certs/<name>/{fullchain,chain,key}.pem + meta.json (written last, holds fingerprint and pending targets), flock
pkg/acme/              Issuer over lego: account per ca host and email in <AccountDir>, dns-01 via an explicit provider list
deployments/           examples: blackbox.yml with the tls_expiry module
```

Commands: `validate` (config summary), `check` (probe all certificates, print days left and the decision, changes nothing).

Planned, see `.md/PLAN_0.md`:
`pkg/rotator` (one cycle blackbox → lego → deploy), `pkg/deliver` (ssh push, agent api server, agent), `pkg/metrics`.

### Key rules of the domain

- renew threshold: `renew_before_days` of the certificate, else `--renew-before-days` / `PROBEROTATOR_RENEW_BEFORE_DAYS`, else 30
- issue when `days_left <= threshold` (inclusive); probe failure is a cycle error, never issue blindly
- blackbox modules that verify certificates (stock `http_2xx`) report no expiry for an expired or invalid certificate;
  use a module with `insecure_skip_verify` (`deployments/blackbox.yml`), otherwise such a certificate is never renewed
- deploy only after a successful issue; a failed deploy keeps the cert in store as pending and the next cycle redeploys it
  without reissuing (let's encrypt rate limits)
- nginx deploy is idempotent by leaf fingerprint: stage in a temp dir as the ssh user, `install` to `*.new` with final
  owner/mode (key 0600), back up to `*.bak`, swap, `nginx -t`, roll back on failure, reload on success
- dns providers are registered explicitly in `pkg/acme/providers.go` (cloudflare, selectel, selectelv2, exec): lego's
  registry of all providers pulls ~230 modules; add a provider with one line there, credentials come from lego's env vars
- container tests (pebble, ssh) are skipped with `go test -short`
- yaml holds structured data only (probe, acme, dns, certificates); scalar runtime settings are flags with env vars

## Build, lint and test

```bash
make build                     # .bin/proberotator, revision from git via -X main.revision
make test                      # race + coverage without mocks
go test ./pkg/integration -run TestNginx_Deploy
golangci-lint run              
go generate ./...              # moq mocks
gofmt -s -w $(find . -type f -name "*.go" -not -path "./vendor/*") && go generate ./... && golangci-lint run && go test -race ./...
```

Run the last line (completion sequence) before considering any change done.

## Code style

- imports: stdlib, blank line, third party, blank line, project packages
- errors: return, never panic; wrap with `fmt.Errorf("failed to ...: %w", err)`; check right away, return early
- no `else if`, avoid `else` and nesting deeper than two levels; use `switch` instead of if-else chains
- functions around 50-60 lines, files under 500, lines under 130
- interfaces on the consumer side, return concrete types; parameter struct for 4+ params (never put ctx in it)
- godoc for every exported element; all other comments, log messages and test messages are lowercase
- logging only via `lgr` with `[DEBUG]`, `[INFO]`, `[WARN]`, `[ERROR]`; never `fmt.Printf` for logs
- comments describe the current code, not its history; no commented out code

## Testing

- testify, table driven tests with `t.Run`, compact one line struct literals per case
- mocks only by moq: `//go:generate moq -out mocks/<x>.go -pkg mocks -skip-ensure -fmt goimports . <X>`, in `mocks/`
  under the package that owns the interface; never testify/mock, never edit generated files
- fixtures in `testdata/`; add tests to the existing `<file>_test.go`
- integrations are tested twice: with `executor.Local` on a temp dir (real files and shell) and with the executor mock
  (exact command sequence, sudo wrapping)
- ssh is tested against a real container (testcontainers, `lscr.io/linuxserver/openssh-server`)

## Libraries

- cli `github.com/jessevdk/go-flags`, logging `github.com/go-pkgz/lgr`
- acme `github.com/go-acme/lego/v4`, ssh `golang.org/x/crypto/ssh` + `github.com/pkg/sftp`, yaml `gopkg.in/yaml.v3`
- http `github.com/go-pkgz/routegroup` + `github.com/go-pkgz/rest`, retries `github.com/go-pkgz/repeater/v2`
- tests `github.com/stretchr/testify`, `github.com/matryer/moq`, `github.com/testcontainers/testcontainers-go`
- no prometheus client libraries: blackbox output and `/metrics` use the text format directly
