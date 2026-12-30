# proberotator

[Русский](README.ru.md) | **English**

Automatic TLS certificate renewal:

1. **blackbox_exporter** reports how many days are left on the certificate a server serves;
2. when `≤ threshold` days are left, **lego** issues a new certificate over DNS-01;
3. only after a successful issue, **proberotator** delivers the certificate to the servers and reloads the service.

blackbox_exporter and lego (v5) are installed on the same VM as proberotator.

## Installation

On the proberotator VM:

- [blackbox_exporter](https://github.com/prometheus/blackbox_exporter) with the `tls_expiry` module from
  [deployments/blackbox.yml](deployments/blackbox.yml). The stock `http_2xx` module verifies certificates and reports no
  expiry for an already expired one, so proberotator would never see it;
- [lego v5](https://github.com/go-acme/lego/releases) as `/usr/local/bin/lego`;
- `make build` → copy `.bin/proberotator` to `/usr/local/bin/`;
- config based on [deployments/config.example.yml](deployments/config.example.yml) in `/etc/proberotator/config.yml`,
  environment based on [.env.example](.env.example) in `/etc/proberotator/proberotator.env` (systemd `EnvironmentFile`).

Check the setup, nothing is changed:

```sh
proberotator validate   # config, lego v5 present, dns provider credentials set
proberotator check      # days left and what would be done: ok / renew; --cert name for one certificate
proberotator run --dry-run
```

### Docker

[`sanekmihailow/proberotator`](https://hub.docker.com/r/sanekmihailow/proberotator) on Docker Hub, with a mirror at
`ghcr.io/sanekmihailow/proberotator`, carries proberotator and lego v5 for linux/amd64 and linux/arm64, tags `X.Y.Z`,
`X.Y` and `latest`; blackbox_exporter runs next to it as its own container. The same image serves as the agent: `agent` as
the command.
`make docker` builds it from the sources.

```sh
docker run -d --name proberotator --env-file proberotator.env \
  -v /etc/proberotator:/etc/proberotator:ro -v proberotator-data:/data -p 8443:8443 \
  sanekmihailow/proberotator:latest   # daemon by default; "run", "check", "validate" work too
```

## Modes

| Command  | What it does | systemd |
|----------|--------------|---------|
| `run`    | one cycle: probe, issue when due, deliver; for cron or a timer | `proberotator-run.service` + `.timer` |
| `daemon` | cycles on an interval, `/metrics`, `/ping` and the agent API | `proberotator.service` |
| `agent`  | on a target server: pulls certificates from the daemon and installs them locally | `proberotator-agent.service` |

`run` and `daemon` never work on the same storage at once: the second one exits with a lock error.

## Probes

Prometheus is not required. blackbox_exporter doesn't poll or store anything by itself: it probes at the moment `/probe`
is requested. Usually Prometheus sends these requests, here proberotator does it, in every cycle (`run` on a timer, or
`daemon` every `PROBEROTATOR_INTERVAL`, 6 hours by default):

1. proberotator requests `/probe` for every address in `probe_targets`;
2. blackbox_exporter connects to that address over TLS and returns the expiry of the certificate the server serves;
3. proberotator takes the earliest expiry of all addresses and compares it with the threshold.

```yaml
probe:
  source: blackbox
  blackbox:
    url: http://127.0.0.1:9115
    module: tls_expiry             # set it: the default http_2xx doesn't see expired certificates
certificates:
  - name: example
    probe_targets: ["example.com:443", "www.example.com:443"]   # host:port, reachable from the blackbox_exporter VM
```

The same request by hand, the answer is the certificate expiry as unix time:

```sh
curl 'http://127.0.0.1:9115/probe?module=tls_expiry&target=example.com:443' | grep probe_ssl_earliest_cert_expiry
# probe_ssl_earliest_cert_expiry 1.7932608e+09
```

When any address gives no answer, the cycle of this certificate fails and nothing is issued.

| `probe.source` | Where the expiry comes from | What it needs |
|----------------|-----------------------------|---------------|
| `blackbox` (default) | a fresh probe via `/probe` | blackbox_exporter only |
| `prometheus` | the latest value in Prometheus (`/api/v1/query`) | Prometheus that already scrapes these addresses through blackbox_exporter |

With `prometheus` the `instance` label must equal the address in `probe_targets`, otherwise set your own
`probe.prometheus.query`.

### Servers behind a CDN

When a CDN fronts the domain, a probe by name sees the certificate of the CDN, not the one on your server. Add the ip of
the server, as in `curl --resolve`: proberotator connects to that ip, but asks for the certificate of the name (SNI).

```yaml
probe_targets: ["example.com:443:10.0.0.5", "example.com:443:10.0.0.6"]   # name:port:ip, one entry per server
```

Leave out the address without an ip (`example.com:443`) then: it checks the CDN. This needs `probe.source: blackbox`, the
`tls_expiry` module and blackbox_exporter 0.24 or newer: older versions don't send the name, and the server may answer
with another certificate. When the certificate is not for the name, proberotator logs a warning. The same by hand:

```sh
curl 'http://127.0.0.1:9115/probe?module=tls_expiry&target=10.0.0.5:443&hostname=example.com' | grep earliest_cert_expiry
```

### Internationalized domains

Internationalized domains (`президент.рф`) can be written as they are in `domains` and `probe_targets`: proberotator
converts them to punycode (`xn--d1abbgf6aiiy.xn--p1ai`) when it loads the config, blackbox_exporter and lego get that.
blackbox_exporter itself doesn't understand them, so use punycode in manual `/probe` requests and in Prometheus configs.

## Renewal threshold

The global threshold is `PROBEROTATOR_RENEW_BEFORE_DAYS` (30 by default), a certificate can override it with
`renew_before_days`. A new certificate is issued when blackbox shows `days_left ≤ threshold`. When blackbox can't be
reached, nothing is issued: no blind renewals.

When a stored certificate is newer than the one blackbox sees, or the previous delivery failed, proberotator delivers
the stored certificate instead of issuing a new one, to stay within Let's Encrypt rate limits.

## Issuing

| `PROBEROTATOR_ISSUER` | How it issues | DNS providers |
|-----------------------|---------------|---------------|
| `lego-cli` (default) | runs the lego v5 binary (`PROBEROTATOR_LEGO`) | every lego provider |
| `lego-lib` | lego v5 library compiled in, the fallback | cloudflare, selectel, selectelv2, exec |

Provider credentials are environment variables named as in lego: `lego dnshelp --code selectelv2`. For Selectel use
`selectelv2`: lego marks `selectel`, the legacy Selectel DNS API, as deprecated.

### DNS accounts

The environment above is the global account. When domains live in other Selectel or Cloudflare accounts, describe
those accounts in the config and point certificates to them:

```yaml
dns:
  default_provider: selectelv2          # global: credentials from SELECTELV2_* in the environment
  accounts:
    cf-client:
      provider: cloudflare
      env: {CF_DNS_API_TOKEN: CF_CLIENT_TOKEN}          # lego variable: env var holding the secret
    selectel-b:
      provider: selectelv2
      env: {SELECTELV2_USERNAME: SEL_B_USER, SELECTELV2_PASSWORD: SEL_B_PASSWORD}
      vars: {SELECTELV2_ACCOUNT_ID: "123456", SELECTELV2_PROJECT_ID: "project-uuid"}   # plain values
certificates:
  - name: client-site
    dns_account: cf-client
```

A certificate takes its dns provider and credentials in this order:

1. `dns_account`: the account's provider and credentials;
2. otherwise `dns_provider` of the certificate, with the global environment;
3. otherwise `dns.default_provider`, with the global environment.

Secrets stay in env vars, the config only names them. An account defines its provider settings completely: the global
variables of that provider are not used for its certificates, so a global token never mixes with an account's key
(`lego-cli` removes the variables `lego dnshelp` lists for the provider from the environment of lego, `lego-lib` clears
them while the provider is made). `validate`, `run` and `daemon` check at start that every account has its env vars set.

## Delivery

`transport` of a target (`certificates[].targets[]`) sets how the certificate gets to the server:

| `transport` | Who connects | Required in the target | `integration` and its options |
|-------------|--------------|------------------------|-------------------------------|
| `ssh` (default) | proberotator to the server | `host`, `user`, `integration` | in the target |
| `agent` | the agent to the daemon, needs `proberotator daemon` | `agent_id`, `token_env` (name of the env var with the agent's token) | in `agent.yml` on the server or in the target, see [below](#agent-targets-described-on-the-rotator) |

```yaml
targets:
  - host: web1.example.com:22      # transport: ssh
    user: deploy
    integration: nginx
    nginx: {cert_path: /etc/nginx/ssl/example.com.crt, key_path: /etc/nginx/ssl/example.com.key, sudo: true}
  - transport: agent
    agent_id: web2
    token_env: PROBEROTATOR_AGENT_WEB2_TOKEN
```

- **ssh**: proberotator connects to the server (key auth, `known_hosts` is checked), stages the files in a temp dir,
  installs them next to the live ones as `*.new` with `sudo install`, backs up to `*.bak`, swaps, runs `nginx -t` and
  rolls back on failure, otherwise reloads the service. Nothing happens when the server already has the certificate;
  a reload that failed is retried in the next cycle.
- **agent**: the agent on the server polls the daemon API with a bearer token and installs the certificate the same way,
  locally. Without TLS the daemon doesn't hand private keys to agents unless `PROBEROTATOR_ALLOW_PLAIN_HTTP` is set.

### Agent without root

The agent doesn't need root: it runs as its own user without a shell, which owns the certificate directory, and sudo
allows only the check and the reload of the service. Examples: [unit](deployments/proberotator-agent.service),
[sudoers](deployments/proberotator-agent.sudoers), [agent.yml](deployments/agent.example.yml).

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin proberotator
install -d -o proberotator -g proberotator -m 0750 /etc/nginx/ssl
visudo -cf proberotator-agent.sudoers && install -m 0440 proberotator-agent.sudoers /etc/sudoers.d/proberotator-agent
```

- Write `sudo -n` right into `test_cmd` and `reload_cmd`, they must match sudoers. `sudo: true` doesn't fit here: it runs
  everything through `sudo -n sh -c`, which needs sudo for any command.
- nginx, apache and haproxy read the key as root, `0600` is enough for them. Services with their own user (Tomcat, Caddy)
  need a common group and `key_mode: "0640"`.
- If the agent ran as root before, give the files it installed to the new user (`chown`).
- The user for **ssh**, unlike the agent's, needs a real shell such as `/bin/sh`.

### Agent targets described on the rotator

To avoid describing paths and commands on every host, describe them in the `transport: agent` target of `config.yml` and
start the agent with `PROBEROTATOR_AGENT_REMOTE=true` (`--remote`). `agent.yml` is optional then. Put repeated parts into
`templates` and reuse them with yaml anchors:

```yaml
templates:                         # blocks to reuse, they do nothing by themselves
  nginx: &nginx
    test_cmd: sudo -n /usr/sbin/nginx -t
    reload_cmd: sudo -n /usr/bin/systemctl reload nginx
certificates:
  - name: example
    targets:
      - transport: agent
        agent_id: web2
        token_env: PROBEROTATOR_AGENT_WEB2_TOKEN
        integration: nginx
        nginx:
          <<: *nginx
          cert_path: /etc/nginx/ssl/example.com.crt
          key_path: /etc/nginx/ssl/example.com.key
```

- Every integration works. The password of a Tomcat keystore stays on the host: set the variable named in
  `keystore_password_env` for the agent.
- The agent reads its targets on every sync, the daemon reads `config.yml` at start: restart it after a change.
- `agent.yml` wins, option by option. The agent logs what was replaced:
  `example: nginx cert_path /etc/ssl/a.crt is taken from agent.yml, /etc/nginx/ssl/a.crt from the server is not applied`.
  When `agent.yml` has another `integration` for the certificate, its entry is used.
- When a target is removed from `config.yml`, the installed files stay in place.

**Security.** Whoever controls the rotator can run any command on hosts with `--remote` as the user of the agent. That is
why such an agent refuses to run as root or over plain http, and sudoers and directory owners limit what it can do.

## Integrations

| `integration` | What it does by default |
|---------------|-------------------------|
| `nginx`   | pem files, `nginx -t`, `systemctl reload nginx` |
| `apache`  | pem files (optional `chain_path`), `apachectl configtest`, `systemctl reload apache2` |
| `caddy`   | pem files, `systemctl reload caddy` |
| `traefik` | pem files, nothing else: the file provider watches them |
| `tomcat`  | pem files for `SSLHostConfig` and/or a keystore: `pkcs12`, `pkcs12-legacy` (old JVMs) or `jks`; `systemctl restart tomcat` |
| `haproxy` | one pem file with the full chain and the private key (`bind ... ssl crt`), `haproxy -c -f /etc/haproxy/haproxy.cfg`, `systemctl reload haproxy` |
| `docker`  | pem files in a dir mounted into the container, `docker restart <container>` |
| `kubernetes` | `kubernetes.io/tls` secret, optional `rollout restart`: through `kubectl` on a host, or `in_cluster: true` for an agent running as a pod |

`test_cmd` and `reload_cmd` override the defaults, `-` turns a command off.

Owner and mode of the installed files are set in the options of the integration (not for `kubernetes`):

| Option | Applies to | Default |
|--------|------------|---------|
| `owner` | all installed files, `user` or `user:group` | the user who installs, root with `sudo` |
| `cert_mode` | `cert_path`, `chain_path` | `0644` |
| `key_mode` | `key_path`, `keystore_path` of tomcat, `pem_path` of haproxy (the key is in that file) | `0600` |

```yaml
nginx:
  cert_path: /etc/ssl/certs/example.com.crt
  key_path: /etc/ssl/private/example.com.key
  owner: root:ssl-cert
  key_mode: "0640"                 # services in the ssl-cert group read the key
  sudo: true
```

Any octal mode is accepted; when it opens the key to every user on the host, proberotator logs a warning. A changed
owner or mode applies when the next certificate is installed: files already in place are left as they are.

Tomcat keystores are written by proberotator itself, no JDK or keytool on the server; the password comes from the env
var named in `keystore_password_env`:

- `jks` with `keystore_mode: merge` (default for jks): the existing keystore is opened with the store password, only
  the entry under `keystore_alias` (the certificate name by default) is replaced, every other entry stays, including
  keys with their own passwords and trusted certificates. Several certificates can share one keystore with different
  aliases. A missing keystore is created; one that doesn't open is left untouched and the deploy fails;
- `keystore_mode: replace` (the only mode of `pkcs12`): a keystore with this certificate only replaces the file. Examples are in
[deployments/config.example.yml](deployments/config.example.yml).

### Kubernetes

- **agent in the cluster** (recommended): the agent runs as a pod ([deployments/kubernetes/agent.yaml](deployments/kubernetes/agent.yaml))
  with `kubernetes.in_cluster: true` and talks to the API server with its service account: no kubectl, no ssh, no host
  outside the cluster. A Role per namespace limits it to `get` and `patch` of the named secrets; `create` is needed only
  for the first creation of a missing secret and can be dropped when the secret exists beforehand;
  One pod serves every certificate listed in its `agent.yml`, in any namespaces; one agent per cluster is enough. On the
  rotator each of these certificates has a target `transport: agent` with the same `agent_id` and `token_env`;
- **kubectl on a host**: over ssh or by an agent on a host with `kubectl` and a kubeconfig, see `kubectl` in the options.

Both apply the secret server-side, so the private key never lands in the `last-applied-configuration` annotation.
Ingress controllers pick up secret changes by themselves; `restart` is for workloads that read the certificate at start;
a restart that failed is retried in the next cycle.


#### Roles for a namespace

The agent runs in the `proberotator` namespace with the `proberotator-agent` service account
([deployments/kubernetes/agent.yaml](deployments/kubernetes/agent.yaml) creates them and the role for `web`). Every other
namespace with secrets to update gets its own Role and RoleBinding, here for the `shop-example-com-tls` secret in `shop`:

```sh
kubectl apply -f - <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: proberotator-agent
  namespace: shop
rules:
  # read and update only the named secrets
  - apiGroups: [""]
    resources: [secrets]
    resourceNames: [shop-example-com-tls]
    verbs: [get, patch]
  # first creation of a missing secret, can't be limited by name; drop it when the secret exists
  - apiGroups: [""]
    resources: [secrets]
    verbs: [create]
  # only with "restart" in agent.yml
  - apiGroups: [apps]
    resources: [deployments]
    resourceNames: [shop]
    verbs: [get, patch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: proberotator-agent
  namespace: shop
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: proberotator-agent
subjects:
  - kind: ServiceAccount
    name: proberotator-agent
    namespace: proberotator
EOF
```

Check what the agent may do:

```sh
SA=system:serviceaccount:proberotator:proberotator-agent
kubectl auth can-i patch secrets/shop-example-com-tls -n shop --as=$SA   # yes
kubectl auth can-i patch secrets/other-tls -n shop --as=$SA              # no
kubectl auth can-i patch deployments/shop -n shop --as=$SA               # yes, only with the restart rule
```

To go without the `create` rule, create the secret once with any certificate, the agent replaces it:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=placeholder \
  -keyout /tmp/tls.key -out /tmp/tls.crt
kubectl -n shop create secret tls shop-example-com-tls --cert=/tmp/tls.crt --key=/tmp/tls.key
rm /tmp/tls.key /tmp/tls.crt
```

Then add the certificate to `agent.yml` in the ConfigMap (`namespace: shop`, `secret: shop-example-com-tls`) and a
target `transport: agent` with the agent's `agent_id` and `token_env` on the rotator.
With `PROBEROTATOR_AGENT_REMOTE` all of this goes into the target itself, but the Role and RoleBinding in the cluster are
still needed.

## History

`run` and `daemon` keep a log of what changed in `<storage>/history.jsonl`, one json object per line: `issued` (with
the days the served certificate had left, the dns provider and account), `issue_failed`, `deployed` and
`deploy_failed` per target, `redeployed` (a stored certificate newer than the served one), and `agent_fetched` when an
agent downloads a certificate from the daemon. A target that already had the certificate, a cycle with nothing to do
and `--dry-run` add nothing, so the file grows only on real changes. Errors are recorded without secrets.

The history is rotated by size: at `--history-max-size` (10 MB) `history.jsonl` becomes `history-<utc time>.jsonl`,
at most `--history-max-files` (10) old files are kept. `history` reads the old files too.

```sh
proberotator history                          # the last 50 events
proberotator history --cert example --since 30d
proberotator history --since 2026-12-01 --limit 0 --json
```

## Metrics

`daemon` serves on `/metrics`: `proberotator_cert_days_left`, `proberotator_cert_threshold_days`,
`proberotator_cert_ok`, `proberotator_cert_pending_targets`, `proberotator_issues_total`,
`proberotator_deploys_total`, `proberotator_last_cycle_success`, `proberotator_last_cycle_timestamp_seconds`.

## Troubleshooting

`--debug` (or `PROBEROTATOR_DEBUG=true`) adds debug logs, before or after the command:

```sh
proberotator run --dry-run --debug     # what blackbox answered, what is stored, what would be done
proberotator run --debug --cert example
proberotator agent --once --debug      # on a target host
```

With `--debug` the log shows:

- the effective settings of the command, without tokens and passwords;
- what blackbox or prometheus answered for every probe target, the stored certificate and its pending targets;
- the lego command line and lego's own debug output (`--log.level debug` is passed to the binary);
- every command run on a host over ssh or locally, every file written over sftp (path, size, mode);
- agent requests to the daemon with the answer: 200, 304 (not changed), 401 (wrong token), 404 (not issued yet);
- kubernetes api calls of the in-cluster agent with their status codes.

Private keys and tokens never reach the log: keys travel over sftp or in request bodies, not in command lines.

The log goes to stdout (journald under systemd, which rotates it). `--log-file` (`PROBEROTATOR_LOG_FILE`) writes it to
a file as well, rotated by size: `--log-max-size` (100 MB), `--log-max-files` (5 old files, gzip compressed) and
`--log-max-age` (30 days, 0 keeps them by count only):

```sh
proberotator daemon --log-file /var/log/proberotator/proberotator.log --log-max-size 50
```

## Development

```sh
make test   # with container tests (docker): sshd, pebble
go test -short ./...                                 # without containers
PROBEROTATOR_TEST_LEGO=/path/to/lego go test ./...   # plus tests with the lego binary
make lint
```
