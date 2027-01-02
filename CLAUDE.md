# proberotator development guide

## Project overview

**proberotator** renews TLS certificates automatically:

1. blackbox_exporter (queried directly via `/probe`, or through Prometheus) reports how many days are left
2. when `days_left <= threshold`, a new certificate is issued with lego over dns-01
3. only after a successful issue, proberotator delivers the certificate to servers and reloads the service

blackbox_exporter and the lego binary are installed on the same vm as proberotator: these are its two runtime dependencies.
Issuers (`--issuer` / `PROBEROTATOR_ISSUER`):
- `lego-cli` (default): runs the lego v5 binary (`--lego` / `PROBEROTATOR_LEGO`), every lego dns provider works;
  lego keeps its account and files in `<storage>/lego`, certificates named by `--cert.name` (the config name)
- `lego-lib` (fallback): lego v5 library compiled in, only the providers listed in `pkg/acme/providers.go`;
  account in `<storage>/accounts`

Delivery is push over ssh/sftp, or pull by an agent running on the target host. The same integration code serves both.
Integrations: nginx, apache, caddy, traefik, tomcat, docker, haproxy (pem files + test + reload presets; haproxy writes one
file: full chain, then the key, 0600), kubernetes (tls secret).

`.env.example` in the root documents every env var (secrets and scalar settings); keep it in step with new flags.

Task, plan and backlog: `.md/TASK_0.md`, `.md/PLAN_0.md`, `.md/BACKLOG.md` (not committed); put ideas for later into the backlog.

## Architecture

```
cmd/proberotator/      cli (go-flags), one file per command; main.go maps the active command to command.run(ctx)
pkg/config/            yaml config, strict decoding (unknown keys fail), defaults, validation; agent.go for agent.yml;
                       remote.go: agent targets sent over the api, merge with agent.yml option by option;
                       idn.go: domains and probe_targets to punycode on load
pkg/bundle/            Bundle (cert, key, not_after, fingerprint), Leaf, DaysLeft, SameDomains, SelfSigned for tests
pkg/executor/          Interface; Local (agent) and Remote (ssh + sftp, known_hosts required unless explicitly disabled)
pkg/integration/       Interface{Deploy}; Executor consumer interface + mocks/; files.go: one file installer, presets per
                       service (filePresets); tomcat.go + keystore.go: pem and/or pkcs12 / pkcs12-legacy / jks built
                       in go (go-pkcs12, keystore-go); kubernetes.go: secret via kubectl, server-side apply;
                       kubernetes_api.go: in_cluster for an agent pod, plain https to the api with the service account
pkg/probe/             Blackbox (/probe, text format) and Prometheus (/api/v1/query); retries via repeater, ErrNoExpiry is final;
                       target.go: "host:port:ip" targets (curl --resolve), blackbox gets ip:port and `hostname` (sni, 0.24+)
pkg/store/             <dir>/certs/<name>/{fullchain,chain,key}.pem + meta.json (written last, holds fingerprint and pending targets), flock
pkg/acme/              CLI (runs `lego run ...`, reads <path>/certificates/<name>.{crt,key,issuer.crt}, checks version and
                       providers via `lego dnshelp`) and Lib (lego compiled in, explicit provider list); both are rotator.Issuer
pkg/deliver/           Pusher: ssh targets via executor.Remote + integration, agent targets are left for the agent to pull;
                       Server: daemon http api (GET /v1/certs/{name} bearer + etag, /v1/targets, /metrics, /ping);
                       Agent: pulls with If-None-Match, rebuilds the bundle from pem, installs via executor.Local
pkg/metrics/           tiny registry rendering the prometheus text format
pkg/history/           <storage>/history.jsonl of changes, rotated by size with lumberjack (history-<utc>.jsonl), Read over all files
pkg/rotator/           one cycle per certificate; consumer interfaces Prober, Issuer, Deployer, Store + mocks/
internal/sshtest/      openssh-server container with a sudo user, key and known_hosts, for tests
internal/pebbletest/   pebble + challtestsrv containers, for tests
deployments/           blackbox.yml (tls_expiry module), config and agent examples (loaded by a test), systemd units,
                       kubernetes/agent.yaml (agent pod with minimal rbac, its agent.yml is loaded by a test)
```

Commands: `validate` (config summary, dns provider credentials), `check` (probe, print days left and the decision,
changes nothing), `run` (one renewal cycle: `--dry-run`, `--force`, `--cert name`; storage via `--storage`/`PROBEROTATOR_STORAGE`),
`daemon` (cycles every `--interval`, holds the storage lock, serves the api), `agent` (pull on a target host, `--once`),
`history` (events from `<storage>/history.jsonl`).

Dockerfile: build with go, lego v5 release binary verified by checksum, alpine runtime (sh kept for lego exec scripts).
The first two stages run on `$BUILDPLATFORM` and cross compile; the release workflow pushes one image (daemon and agent) for
amd64 and arm64 to ghcr.io, and to docker hub when `DOCKERHUB_USERNAME` (variable) and `DOCKERHUB_TOKEN` (secret) are set.
CI (`.github/workflows/ci.yml`): full tests with containers and the lego binary, mocks up to date, golangci-lint, image build,
govulncheck for the code and trivy for the image: a new vulnerability fails the build, update go in `go.mod` or the package.

### Key rules of the domain

- renew threshold: `renew_before_days` of the certificate, else `--renew-before-days` / `PROBEROTATOR_RENEW_BEFORE_DAYS`, else 30
- issue when `days_left <= threshold` (inclusive); probe failure is a cycle error, never issue blindly
- blackbox modules that verify certificates (stock `http_2xx`) report no expiry for an expired or invalid certificate;
  use a module with `insecure_skip_verify` (`deployments/blackbox.yml`), otherwise such a certificate is never renewed
- deploy only after a successful issue; a failed deploy keeps the cert in store as pending and the next cycle redeploys it
  without reissuing (let's encrypt rate limits)
- when the stored certificate expires later than the served one, it is redeployed instead of reissued; compare with the
  served expiry, not with the threshold: cas issue short-lived (6 day) certificates too
- a stored certificate whose domains differ from the config is ignored, pending deploys of it are dropped
- history records real changes only: `deployed` when the integration changed the target (Deployer returns changed),
  no events for nothing-to-do cycles or `--dry-run`; agent targets are recorded by the daemon as `agent_fetched` on a
  200; a failing history only logs a warning; never put secrets into events
- dns provider credentials are checked at start (`validate`, `run`, `daemon`), not at renewal time
- dns accounts (`dns.accounts`, certificate `dns_account`): a provider with its own credentials; `env` maps a lego
  variable to the env var holding the secret, `vars` holds plain values. An account replaces the provider's global
  variables completely: lego-cli strips the vars `lego dnshelp` lists and sets the account's in the child env, lego-lib
  swaps os env under a mutex while the provider is made (`NewProviderWithEnv`, prefixes in providers.go)
- agent `--remote`: targets and commands come from `GET /v1/targets` (targets matched by token, unset options left out so
  older agents survive new ones), agent.yml wins per option and overrides are logged once; https only, refuses root:
  the rotator runs commands as the agent's user, sudoers with exact commands limit it. An agent target without
  `integration` is described on the agent. The keystore password env is checked on the agent only (`ErrNoPassword`)
- `templates` in yaml configs only holds anchors
- the daemon refuses to serve private keys to agents over plain http unless `--allow-plain-http`; agent tokens come
  from env vars named in `token_env`, compared in constant time; an unknown certificate answers 401 like a bad token
- file integrations deploy idempotently by leaf fingerprint: stage in a temp dir as the ssh user, `install` to `*.new` with final
  owner/mode (`cert_mode` 0644, `key_mode` 0600 by default; `key_mode` covers every file with the key: keystore, haproxy pem), back up to `*.bak`, swap, `nginx -t`, roll back on failure, reload on success;
  `.<file>.reload-pending` is created before the swap and removed after the reload, while it exists an unchanged certificate
  gets the config test and the reload again (dot file: haproxy loads any other file of a crt dir)
- lego-lib registers dns providers explicitly in `pkg/acme/providers.go` (cloudflare, selectel, selectelv2, exec): lego's
  registry of all providers pulls ~230 modules; lego-cli has them all. credentials always come from lego's env vars
- lego-cli needs lego v5+: flags go after the command (`lego run --path ...`). `run` renews only when lego thinks it is
  due and sleeps randomly first, so proberotator passes `--renew-force --no-random-sleep --force-cert-domains`: the
  decision to issue is proberotator's
- lego-cli provider check: `lego dnshelp --code X` must succeed, and when it lists credentials at least one must be set
  (providers accept alternative credential sets and aliases)
- `make e2e-k8s` builds the image and runs TestAgentPod_InK3s: the agent pod from deployments/kubernetes/agent.yaml in
  k3s pulls from a daemon on the host (docker bridge gateway) and writes the secret; skipped without PROBEROTATOR_TEST_IMAGE
- container tests (pebble, ssh) are skipped with `go test -short`; lego-cli tests need the lego binary from
  `PROBEROTATOR_TEST_LEGO` or PATH and are skipped without it
- tomcat jks defaults to keystore_mode merge: load with the store password, replace only our alias (certificate name by
  default), store; foreign keys stay encrypted with their own passwords. pkcs12 is replace only. config validation
  rejects a keystore file shared without merge or with a duplicate alias (per host for ssh, per agent config)
- tomcat keystores: idempotency reads the keystore back with its password; the password env is read where the deploy
  runs (rotator for ssh targets, agent for agent targets); keytool test checks the files with real java
- kubernetes in_cluster: no client-go; token re-read on every deploy (projected tokens rotate); rbac get+patch by
  resourceNames, create only for the first creation (an apply that creates needs patch and create, create can't be
  limited by name) — verified on k3s; rejected for ssh targets by config validation
- kubernetes secrets are applied with `--server-side`: client-side apply copies the private key into the
  last-applied-configuration annotation
- kubernetes restarts: the `proberotator/restart-pending` annotation is applied with the certificate and lists workloads
  still to restart; an unchanged secret gets only those restarts again, the annotation is removed when all succeed
- yaml holds structured data only (probe, acme, dns, certificates); scalar runtime settings are flags with env vars

### Logs

stdout always (journald rotates it); `--log-file` adds a lumberjack-rotated file (`logFileOpts` in main.go, size,
count, age, gzip). lgr writes everything to Out and copies errors to stderr, so only Out is tee'd to the file;
lego library logs get the same writer via `acme.SetLogLevel`.

### Debug logs

`--debug` / `PROBEROTATOR_DEBUG` (global, before or after the command) turns on lgr debug and lego debug (`--log.level
debug` for the binary, `acme.SetLogLevel` for the library). Add `[DEBUG]` lines where a failure needs context, never
with secrets: keys go over sftp or in request bodies, tokens and passwords are not logged (TestDebugLogsHaveNoSecrets).
Empty boolean env vars count as unset (`boolEnvs` in main.go): go-flags would turn the option on.

## Changelog and versions

`CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and SemVer. Every user-visible change
(feature, fix, behavior or config change) gets an entry under `## [Unreleased]` in the same commit, in the
`Added` / `Changed` / `Fixed` / `Removed` sections, written for the operator: what changed and why it matters. A release
moves `[Unreleased]` into `## [X.Y.Z] - YYYY-MM-DD`, updates the compare links at the bottom and is tagged `vX.Y.Z`;
the binary takes its version from the tag (`git describe` in the Makefile, `-X main.revision`). Pushing the tag runs
`.github/workflows/release.yml`: tests, a check that the tag is on main, binaries for linux/darwin amd64/arm64,
`SHA256SUMS`, notes from the version's
CHANGELOG section (`.github/scripts/release-notes.sh`), so the CHANGELOG section must exist before tagging.

Pull requests never make a release: a PR is named after its change, without `Release` and a version, and its entries stay
under `[Unreleased]`. It is merged with a merge commit, not squashed. A release is made on `main`, only when the user asks
for it:

1. a commit `Release vX.Y.Z: <main changes>` on `main`, with 2-5 short points in the body, changes only the CHANGELOG: the
   entries move into `[X.Y.Z]` with the date of the release. The section becomes the notes on github, so every entry is cut to
   one short sentence and ends with links to its PRs: `([#7](https://github.com/sanekmihailow/probeRotator/pull/7))`. The compare link at the bottom
   of the CHANGELOG becomes the first line of the notes;
2. the tag `vX.Y.Z` goes on that commit: the release workflow refuses a tag that is not on `main`;
3. the user confirms the push of the commit and the tag.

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

- imports: stdlib, blank line, third party, blank line, project packages (`goimports -local github.com/sanekmihailow/proberotator`)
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
