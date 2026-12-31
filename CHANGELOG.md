# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- The release binaries are built with go 1.26.12 instead of 1.26.5: known vulnerabilities of its tls and http code are
  fixed. Update the binary on every host, the daemon and the agents use this code.
- The docker image takes the current alpine packages: busybox, openssl and zlib of 0.5.1 had known vulnerabilities.

## [0.5.1] - 2026-12-30

### Added
- Docker images for linux/amd64 and linux/arm64 with every release: `sanekmihailow/proberotator` ([#7](https://github.com/sanekmihailow/probeRotator/pull/7))

### Changed
- The image is based on alpine 3.22 ([#7](https://github.com/sanekmihailow/probeRotator/pull/7))

## [0.5.0] - 2026-12-25

### Added
- `check --cert <name>` (repeatable) probes only the given certificates, as `run --cert` does. Unlike `run --dry-run` it
  doesn't need the storage, so it works while the daemon runs and as any user who can read the config.
- `validate` warns when `acme.email` is still on a domain like `example.com`: the ca refuses it, and only at the first
  issue.
- A warning when a server has an older certificate than the stored one while the threshold is not reached yet: someone may
  have put the old one back. As before, the stored certificate is deployed again at the threshold.

### Fixed
- A target is tried once per cycle. A pending deploy was followed by a second one to the same host when the probe still
  saw the old certificate: right after a reload, or after a failure. It doubled the errors in the log and left an extra
  `redeployed` in the history.
- `verify: true` probes up to 5 times, 2 seconds apart, instead of once right after the deploy: a service that takes a
  moment to reload (nginx with a big config) made a successful renewal look failed.
- Extra words after a command are an error: `check example.com` silently checked every certificate, now it says to use
  `--cert`.

## [0.4.0] - 2026-12-25

### Added
- **Agent targets described on the rotator**: a `transport: agent` target takes `integration` with all its options,
  commands included, and an agent started with `--remote` / `PROBEROTATOR_AGENT_REMOTE` gets them from the daemon
  (`GET /v1/targets`, only the targets of its token). `agent.yml` becomes optional: what it sets wins option by option, and
  the log shows both values. Whoever controls the rotator runs commands on such hosts as the agent's user, so `--remote`
  refuses to run as root and over plain http.
- `templates` in `config.yml` and `agent.yml`: a place for yaml anchors, to reuse commands and options with `<<: *name`.
- `deployments/proberotator-agent.sudoers`: the exact commands an agent without root may run.

### Changed
- The example unit of the agent runs as the user `proberotator` without a shell instead of root. Agents already installed
  keep working; when you switch one over, give the installed certificates to the new user.
- `integration` of a `transport: agent` target is validated: wrong options there, ignored before, are a config error now.

### Fixed
- An agent that installs one certificate for two services (e.g. nginx and haproxy) installs it for both: the second one
  was skipped as already installed.
- The comment about sudo in `config.example.yml`: `sudo: true` needs passwordless sudo for all commands, a list of
  commands in sudoers doesn't work with it.

## [0.3.0] - 2026-12-25

### Added
- `probe_targets` accept `host:port:ip`, as in `curl --resolve`: the probe connects to the ip and asks for the certificate
  of the host. For servers behind a CDN, where the public name shows the certificate of the CDN and not the one on the
  server. Needs `probe.source: blackbox` and blackbox_exporter 0.24+; a certificate for other names is logged as a warning.
- `key_mode` and `cert_mode` of installed files, for keys read through a group (`owner: root:ssl-cert`, `key_mode: "0640"`).
  `cert_mode` (0644 by default) is for `cert_path` and `chain_path`, `key_mode` (0600 by default) for `key_path`, the
  tomcat keystore and the haproxy `pem_path`, which holds the key too. Any octal mode is accepted, a key open to every
  user is logged as a warning. A changed mode applies when the next certificate is installed.

## [0.2.0] - 2026-12-24

### Added
- **History of changes** in `<storage>/history.jsonl` and the `history` command (`--cert`, `--since 30d|12h|date`,
  `--limit`, `--json`): `issued` with the days the served certificate had left and the dns provider and account,
  `issue_failed`, `deployed` / `deploy_failed` per target, `redeployed`, and `agent_fetched` when an agent downloads a
  certificate from the daemon. Only real changes are written: a target that already had the certificate, a cycle with
  nothing to do and `--dry-run` add nothing. A failing history never fails a cycle. The history is rotated by size
  (`--history-max-size`, 10 MB; `--history-max-files`, 10 old files), `history` reads the rotated files too.
- `--log-file` / `PROBEROTATOR_LOG_FILE`: the log goes to a file as well as to stdout, rotated by size
  (`--log-max-size`, 100 MB), number (`--log-max-files`, 5, gzip compressed) and age (`--log-max-age`, 30 days);
  lego library logs go there too.
- Release workflow (`.github/workflows/release.yml`): a pushed `v*` tag makes a github release with `proberotator`
  binaries for linux and macos (amd64, arm64) in tar.gz archives with LICENSE, both READMEs and CHANGELOG,
  named `proberotator-<os>-<arch>.tar.gz`, `SHA256SUMS` and the notes of that version taken from CHANGELOG.md. Failed
  tests, a tag that is not on `main` or has no CHANGELOG section stop the release. Run it by hand with a tag for
  releases tagged before the workflow existed.
- Internationalized domains (`президент.рф`) in `domains` and `probe_targets`: they are converted to punycode when the
  config is loaded, so blackbox_exporter, prometheus queries and lego get `xn--...`. Before, only punycode worked: the
  probe could not resolve such a name. An invalid name is a config error, shown by `validate`.

### Changed
- The environment example moved to `.env.example` in the repository root (was `deployments/proberotator.env.example`)
  and explains how systemd, docker and a shell load it; proberotator doesn't read `.env` by itself.
- GitHub Actions run on Node.js 24: `actions/checkout@v7`, `actions/setup-go@v7`, `golangci/golangci-lint-action@v9`,
  `docker/setup-buildx-action@v4`, `docker/build-push-action@v7` (Node.js 20 actions are deprecated on the runners).
- The deployer reports whether a target changed, so `deployed` means a real install, not a target that already had
  the certificate.

### Fixed
- A failed reload or restart of a service is retried in the next cycle. Before, the certificate was already on disk, so
  the next cycle found nothing to do: the error disappeared and the service kept serving the old certificate. An empty
  `.<file>.reload-pending` next to the certificate marks the pending reload and is removed when the reload succeeds;
  the config test runs again before the retry. Applies to every file integration, over ssh and with the agent.
- Kubernetes: a failed `restart` is retried in the next cycle too, through `kubectl` and with `in_cluster`. The
  `proberotator/restart-pending` annotation of the secret lists the workloads still to restart; those already restarted
  are not restarted again, and one failing workload no longer stops the others. No new rbac rules are needed.

## [0.1.0] - 2026-12-17

The first version: blackbox_exporter tells how many days a served certificate has left, lego issues a new one over
dns-01 when the threshold is reached, and proberotator delivers it to the servers only after a successful issue.

### Added
- **Renewal cycle** (`pkg/rotator`): the earliest expiry across a certificate's `probe_targets` is compared with the
  threshold, a new certificate is issued when `days_left <= threshold` (inclusive). A probe that fails or reports no
  expiry is an error of the cycle: nothing is issued blindly. One failing certificate doesn't stop the others.
- **Renew threshold**: `renew_before_days` of a certificate, else `--renew-before-days` /
  `PROBEROTATOR_RENEW_BEFORE_DAYS`, else 30 days.
- **Probe sources** (`pkg/probe`): blackbox_exporter queried directly on `/probe`, or prometheus that scrapes it
  (`probe.prometheus.query`, `%s` is the target). Network errors and 5xx are retried with backoff, a missing expiry is
  final. `deployments/blackbox.yml` has the `tls_expiry` module: the stock `http_2xx` verifies certificates and reports
  no expiry for an already expired one, so such a certificate would never be renewed.
- **Issuing with lego v5**, two issuers selected with `--issuer` / `PROBEROTATOR_ISSUER`:
  - `lego-cli` (default): runs the lego binary installed next to proberotator (`PROBEROTATOR_LEGO`), every lego dns
    provider works. lego's own renewal logic is overridden with `--renew-force --no-random-sleep --force-cert-domains`,
    the decision to issue stays with proberotator; certificates are named by `--cert.name`. The binary version (v5+)
    and the provider credentials (`lego dnshelp`) are checked at start;
  - `lego-lib`: lego compiled in as a fallback, with an explicit provider list (cloudflare, selectel, selectelv2,
    exec): lego's registry of all providers pulls ~230 modules.
- **DNS accounts**: `dns.accounts` with a provider and its own credentials, a certificate points to one with
  `dns_account`, for domains in other Selectel or Cloudflare accounts. Secrets stay in env vars (`env` names them),
  plain values go to `vars`; an account replaces the provider's global variables completely. Order: `dns_account`,
  else `dns_provider`, else `dns.default_provider`.
- **Certificate store** (`pkg/store`): full chain, chain, key (0600) and `meta.json` per certificate, written atomically
  with `meta.json` last, so an interrupted save is detected; a file lock keeps `run` and `daemon` apart.
- **Rate limit protection**: a failed deploy keeps the certificate pending and the next cycle redeploys it without
  issuing; a stored certificate that expires later than the served one is redeployed instead of reissued (compared
  with the served expiry, since cas issue 6 day certificates too); a warning when the ca issues a certificate for no
  more days than the threshold.
- **Delivery over ssh** (`pkg/deliver`, `pkg/executor`): key auth, `known_hosts` required, sftp for files, `sudo -n`
  for privileged commands; ssh commands stop on context cancellation.
- **Integrations** (`pkg/integration`), idempotent by the leaf fingerprint: files staged in a temp dir, installed as
  `*.new` with the final owner and mode, the live ones backed up to `*.bak`, swapped, the config checked and rolled
  back on failure, the service reloaded on success:
  - `nginx`, `apache` (optional `chain_path`), `caddy`, `traefik`, `docker` (restart a container);
  - `haproxy`: one pem file with the full chain and the private key for `bind ... ssl crt`;
  - `tomcat`: pem files and/or a keystore built in go without a jdk: `pkcs12`, `pkcs12-legacy` for old jvms, or
    `jks`. jks defaults to `keystore_mode: merge`: only our alias is replaced and every other entry stays, keys with
    their own passwords included; `replace` writes a keystore with this certificate only;
  - `kubernetes`: a `kubernetes.io/tls` secret applied server-side (the key never lands in the
    last-applied-configuration annotation), optional `rollout restart`; through `kubectl` on a host, or `in_cluster`
    for an agent running as a pod, talking to the api with its service account.
- **Commands**: `validate` (config, lego, dns credentials), `check` (days left and the decision, changes nothing),
  `run` (one cycle; `--dry-run`, `--force`, `--cert`), `daemon` (cycles on an interval, `/metrics`, `/ping` and the
  agent api), `agent` (pull on a target host, `--once`).
- **Agent api**: `GET /v1/certs/{name}` with a bearer token per agent, compared in constant time; an unchanged
  certificate answers 304 by etag; an unknown certificate answers 401 like a wrong token; private keys are not served
  over plain http unless `--allow-plain-http`.
- **Kubernetes agent pod**: `deployments/kubernetes/agent.yaml` with a service account, roles limited to the named
  secrets, the agent config in a ConfigMap, a non-root read-only deployment; one pod serves many certificates and
  namespaces. README shows the roles for another namespace and how to check them.
- **Metrics** in the prometheus text format: days left, threshold, per certificate status and pending targets, issue
  and deploy counters, last cycle time and result.
- **Strict config** (`pkg/config`): unknown keys fail, all errors reported at once; keystore files shared by
  certificates without merge mode or with a duplicate alias are rejected.
- **`--debug`** / `PROBEROTATOR_DEBUG`, before or after the command: probe answers, stored state, the lego command line
  and lego's debug output, commands run on hosts, files written over sftp, agent requests and kubernetes api calls,
  without tokens or keys. An empty boolean env var counts as unset, so `PROBEROTATOR_ALLOW_PLAIN_HTTP=` in an env file
  doesn't allow keys over plain http.
- **Deployment**: config, agent and env examples (loaded by tests), systemd units for the daemon, the run timer and the
  agent, a Dockerfile with lego v5 checked against its release checksums, github actions ci.
- **Tests** against real software in containers: openssh-server, pebble with challtestsrv, k3s, java keytool, haproxy;
  `make e2e-k8s` runs the agent pod in k3s against a daemon on the host.

[Unreleased]: https://github.com/sanekmihailow/probeRotator/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/sanekmihailow/probeRotator/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/sanekmihailow/probeRotator/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/sanekmihailow/probeRotator/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/sanekmihailow/probeRotator/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/sanekmihailow/probeRotator/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/sanekmihailow/probeRotator/releases/tag/v0.1.0
