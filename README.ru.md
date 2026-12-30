# proberotator

**Русский** | [English](README.md)

Автоматическое обновление TLS-сертификатов:

1. **blackbox_exporter** сообщает, сколько дней осталось у сертификата, который отдаёт сервер;
2. когда осталось `≤ порога` дней, **lego** выпускает новый сертификат через DNS-01;
3. только после успешного выпуска **proberotator** доставляет сертификат на серверы и перезагружает службу.

blackbox_exporter и lego (v5) ставятся на ту же ВМ, что и proberotator.

## Установка

На ВМ с proberotator:

- [blackbox_exporter](https://github.com/prometheus/blackbox_exporter) с модулем `tls_expiry` из
  [deployments/blackbox.yml](deployments/blackbox.yml). Стандартный `http_2xx` проверяет сертификат и для уже
  истёкшего не отдаёт срок, такой сертификат proberotator не увидел бы;
- [lego v5](https://github.com/go-acme/lego/releases) в `/usr/local/bin/lego`;
- `make build` → `.bin/proberotator` в `/usr/local/bin/`;
- конфиг по образцу [deployments/config.example.yml](deployments/config.example.yml) в `/etc/proberotator/config.yml`,
  переменные окружения по образцу [.env.example](.env.example) в `/etc/proberotator/proberotator.env` (systemd `EnvironmentFile`).

Проверка настройки, ничего не меняет:

```sh
proberotator validate   # конфиг, наличие lego v5 и учётных данных DNS-провайдеров
proberotator check      # сколько дней осталось и что будет сделано: ok / renew; --cert name для одного сертификата
proberotator run --dry-run
```

### Docker

В [`sanekmihailow/proberotator`](https://hub.docker.com/r/sanekmihailow/proberotator) на Docker Hub (зеркало
`ghcr.io/sanekmihailow/proberotator`) лежат proberotator и lego v5 для linux/amd64 и linux/arm64, теги `X.Y.Z`, `X.Y` и
`latest`; blackbox_exporter запускается рядом своим контейнером. Этот же образ работает агентом: команда `agent`.
`make docker` собирает его из исходников.

```sh
docker run -d --name proberotator --env-file proberotator.env \
  -v /etc/proberotator:/etc/proberotator:ro -v proberotator-data:/data -p 8443:8443 \
  sanekmihailow/proberotator:latest   # по умолчанию daemon; работают и "run", "check", "validate"
```

## Режимы

| Команда  | Что делает | systemd |
|----------|------------|---------|
| `run`    | один цикл: опрос, выпуск при необходимости, доставка; для cron или таймера | `proberotator-run.service` + `.timer` |
| `daemon` | циклы по интервалу, `/metrics`, `/ping` и API для агентов | `proberotator.service` |
| `agent`  | на целевом сервере: забирает сертификаты у daemon и ставит их локально | `proberotator-agent.service` |

`run` и `daemon` не работают одновременно с одним хранилищем: второй завершится с ошибкой блокировки.

## Пробы

Prometheus не нужен. blackbox_exporter сам ничего не опрашивает и не хранит: он делает пробу в момент запроса к
`/probe`. Обычно эти запросы шлёт Prometheus, здесь их шлёт сам proberotator, в каждом цикле (`run` по таймеру или
`daemon` раз в `PROBEROTATOR_INTERVAL`, по умолчанию 6 часов):

1. proberotator запрашивает `/probe` для каждого адреса из `probe_targets`;
2. blackbox_exporter подключается к этому адресу по TLS и возвращает срок сертификата, который отдаёт сервер;
3. proberotator берёт самый ранний срок из всех адресов и сравнивает его с порогом.

```yaml
probe:
  source: blackbox
  blackbox:
    url: http://127.0.0.1:9115
    module: tls_expiry             # задайте явно: по умолчанию http_2xx, он не видит истёкшие сертификаты
certificates:
  - name: example
    probe_targets: ["example.com:443", "www.example.com:443"]   # host:port, доступные с ВМ с blackbox_exporter
```

Тот же запрос вручную, ответ — время окончания сертификата в формате Unix:

```sh
curl 'http://127.0.0.1:9115/probe?module=tls_expiry&target=example.com:443' | grep probe_ssl_earliest_cert_expiry
# probe_ssl_earliest_cert_expiry 1.7932608e+09
```

Если хотя бы один адрес не ответил, цикл этого сертификата завершается ошибкой и выпуска нет.

| `probe.source` | Откуда берётся срок | Что нужно |
|----------------|---------------------|-----------|
| `blackbox` (по умолчанию) | свежая проба через `/probe` | только blackbox_exporter |
| `prometheus` | последнее значение из Prometheus (`/api/v1/query`) | Prometheus, который уже опрашивает эти адреса через blackbox_exporter |

Для `prometheus` метка `instance` должна совпадать с адресом из `probe_targets`, иначе задайте свой
`probe.prometheus.query`.

### Серверы за CDN

Если домен закрыт CDN, проба по имени увидит сертификат CDN, а не тот, что стоит на вашем сервере. Допишите к адресу IP
сервера, как в `curl --resolve`: proberotator подключится к этому IP, но запросит сертификат для указанного имени (SNI).

```yaml
probe_targets: ["example.com:443:10.0.0.5", "example.com:443:10.0.0.6"]   # имя:порт:ip, каждый сервер отдельно
```

Адрес без IP (`example.com:443`) в этом случае не указывайте: он проверяет CDN. Нужны `probe.source: blackbox`, модуль
`tls_expiry` и blackbox_exporter 0.24 или новее: старые версии не передают имя, и сервер может ответить другим
сертификатом. Если имя в сертификате не совпало, proberotator пишет предупреждение в лог. То же самое вручную:

```sh
curl 'http://127.0.0.1:9115/probe?module=tls_expiry&target=10.0.0.5:443&hostname=example.com' | grep earliest_cert_expiry
```

### Домены на кириллице

Домены на кириллице (`президент.рф`) в `domains` и `probe_targets` можно писать как есть: proberotator при загрузке
конфига переводит их в punycode (`xn--d1abbgf6aiiy.xn--p1ai`), и blackbox_exporter и lego получают уже его. Сам
blackbox_exporter кириллицу не понимает, поэтому в ручных запросах к `/probe` и в настройках Prometheus нужен punycode.

## Порог обновления

Общий порог задаётся в `PROBEROTATOR_RENEW_BEFORE_DAYS` (по умолчанию 30), для сертификата его можно переопределить
полем `renew_before_days`. Выпуск запускается, когда blackbox показывает `days_left ≤ порог`. Если blackbox недоступен,
выпуска нет: вслепую не обновляем.

Если на сервер уже доставлен сертификат новее, чем видит blackbox, или доставка в прошлый раз не удалась,
proberotator доставляет сохранённый сертификат и не выпускает новый, чтобы не упереться в лимиты Let's Encrypt.

## Выпуск

| `PROBEROTATOR_ISSUER` | Как выпускает | DNS-провайдеры |
|-----------------------|---------------|----------------|
| `lego-cli` (по умолчанию) | запускает бинарник lego v5 (`PROBEROTATOR_LEGO`) | все провайдеры lego |
| `lego-lib` | встроенная библиотека lego v5, запасной вариант | cloudflare, selectel, selectelv2, exec |

Учётные данные провайдера передаются через переменные окружения с именами из lego: `lego dnshelp --code selectelv2`.
Для Selectel используйте `selectelv2`: `selectel`, старый DNS API Selectel, lego помечает устаревшим.

### DNS-аккаунты

Окружение выше — общий аккаунт. Если домены живут в других аккаунтах Selectel или Cloudflare, опишите эти аккаунты в
конфиге и укажите их у сертификатов:

```yaml
dns:
  default_provider: selectelv2          # общий: учётные данные из SELECTELV2_* в окружении
  accounts:
    cf-client:
      provider: cloudflare
      env: {CF_DNS_API_TOKEN: CF_CLIENT_TOKEN}          # переменная lego: переменная окружения с секретом
    selectel-b:
      provider: selectelv2
      env: {SELECTELV2_USERNAME: SEL_B_USER, SELECTELV2_PASSWORD: SEL_B_PASSWORD}
      vars: {SELECTELV2_ACCOUNT_ID: "123456", SELECTELV2_PROJECT_ID: "project-uuid"}   # открытые значения
certificates:
  - name: client-site
    dns_account: cf-client
```

Сертификат берёт DNS-провайдера и учётные данные в таком порядке:

1. `dns_account`: провайдер и учётные данные этого аккаунта;
2. иначе `dns_provider` сертификата с общими переменными окружения;
3. иначе `dns.default_provider` с общими переменными окружения.

Секреты остаются в переменных окружения, конфиг только называет их. Аккаунт задаёт настройки провайдера целиком: общие
переменные этого провайдера для его сертификатов не используются, так что общий токен не смешается с ключом аккаунта
(`lego-cli` убирает из окружения lego переменные, которые `lego dnshelp` перечисляет для провайдера, `lego-lib`
очищает их на время создания провайдера). `validate`, `run` и `daemon` при старте проверяют, что у каждого аккаунта
заданы его переменные.

## Доставка

`transport` у цели (`certificates[].targets[]`) задаёт, как сертификат попадает на сервер:

| `transport` | Кто подключается | Обязательно в цели | `integration` и её настройки |
|-------------|------------------|--------------------|------------------------------|
| `ssh` (по умолчанию) | proberotator к серверу | `host`, `user`, `integration` | в самой цели |
| `agent` | агент к daemon, нужен `proberotator daemon` | `agent_id`, `token_env` (имя переменной с токеном агента) | в `agent.yml` на сервере или в самой цели, см. [ниже](#цели-агента-на-стороне-rotator) |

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

- **ssh**: proberotator подключается к серверу (ключ, обязательная проверка `known_hosts`), кладёт файлы во временную
  папку, через `sudo install` ставит их рядом с рабочими как `*.new`, делает бэкап в `*.bak`, подменяет, запускает
  проверку конфига и при ошибке откатывает, иначе перезагружает службу. Если на сервере уже этот сертификат, ничего
  не делает; неудачную перезагрузку повторяет в следующем цикле.
- **agent**: агент на сервере опрашивает API daemon с Bearer-токеном и ставит сертификат так же, локально. Без TLS
  daemon не отдаёт ключи агентам, если не включить `PROBEROTATOR_ALLOW_PLAIN_HTTP`.

### Агент без root

Агенту root не нужен: он работает от своего пользователя без shell, которому принадлежит папка с сертификатами, а через
sudo разрешены только проверка и перезагрузка службы. Примеры: [служба](deployments/proberotator-agent.service),
[sudoers](deployments/proberotator-agent.sudoers), [agent.yml](deployments/agent.example.yml).

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin proberotator
install -d -o proberotator -g proberotator -m 0750 /etc/nginx/ssl
visudo -cf proberotator-agent.sudoers && install -m 0440 proberotator-agent.sudoers /etc/sudoers.d/proberotator-agent
```

- Команды пишутся с `sudo -n` прямо в `test_cmd` и `reload_cmd` и должны совпадать с sudoers. `sudo: true` здесь не
  подходит: он запускает всё через `sudo -n sh -c`, для этого пришлось бы разрешить любые команды.
- nginx, apache и haproxy читают ключ от root, им хватает `0600`. Службам под своим пользователем (Tomcat, Caddy) нужны
  общая группа и `key_mode: "0640"`.
- Если раньше агент работал от root, передайте новому пользователю уже установленные файлы (`chown`).
- Пользователю для **ssh**, в отличие от агента, нужен настоящий shell, например `/bin/sh`.

### Цели агента на стороне rotator

Чтобы не описывать пути и команды на каждой машине, опишите их у цели `transport: agent` в `config.yml`, а агента
запустите с `PROBEROTATOR_AGENT_REMOTE=true` (`--remote`). Файл `agent.yml` тогда не обязателен. Повторы удобно вынести
в `templates` и подставлять якорями YAML:

```yaml
templates:                         # заготовки, сами по себе ничего не делают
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

- Работают все интеграции. Пароль хранилища Tomcat остаётся на машине: переменную из `keystore_password_env` задают агенту.
- Агент перечитывает цели при каждом опросе, а daemon читает `config.yml` при запуске: после правки перезапустите его.
- `agent.yml` главнее, по каждому параметру отдельно. В логе агента видно, что заменено:
  `example: nginx cert_path /etc/ssl/a.crt is taken from agent.yml, /etc/nginx/ssl/a.crt from the server is not applied`.
  Если в `agent.yml` у сертификата другая `integration`, действует запись из него.
- Когда цель убирают из `config.yml`, установленные файлы остаются на месте.

**Безопасность.** Кто управляет rotator, может выполнить на машинах с `--remote` любую команду от пользователя агента.
Поэтому такой агент не запускается от root и не работает по HTTP, а его права ограничивают sudoers и владелец папок.

## Интеграции

| `integration` | Что делает по умолчанию |
|---------------|-------------------------|
| `nginx`   | PEM-файлы, `nginx -t`, `systemctl reload nginx` |
| `apache`  | PEM-файлы (по желанию `chain_path`), `apachectl configtest`, `systemctl reload apache2` |
| `caddy`   | PEM-файлы, `systemctl reload caddy` |
| `traefik` | PEM-файлы и всё: file provider сам следит за ними |
| `tomcat`  | PEM-файлы для `SSLHostConfig` и/или хранилище ключей: `pkcs12`, `pkcs12-legacy` (старые JVM) или `jks`; `systemctl restart tomcat` |
| `haproxy` | один PEM-файл с цепочкой и закрытым ключом (`bind ... ssl crt`), `haproxy -c -f /etc/haproxy/haproxy.cfg`, `systemctl reload haproxy` |
| `docker`  | PEM-файлы в папке, примонтированной в контейнер, `docker restart <container>` |
| `kubernetes` | Secret `kubernetes.io/tls`, по желанию `rollout restart`: через `kubectl` на хосте или `in_cluster: true` для агента в поде |

`test_cmd` и `reload_cmd` заменяют команды по умолчанию, `-` отключает команду.

Владелец и права установленных файлов задаются в настройках интеграции (кроме `kubernetes`):

| Параметр | К чему применяется | По умолчанию |
|----------|--------------------|--------------|
| `owner` | все установленные файлы, `user` или `user:group` | кто устанавливает, с `sudo` это root |
| `cert_mode` | `cert_path`, `chain_path` | `0644` |
| `key_mode` | `key_path`, `keystore_path` у tomcat, `pem_path` у haproxy (ключ лежит в этом же файле) | `0600` |

```yaml
nginx:
  cert_path: /etc/ssl/certs/example.com.crt
  key_path: /etc/ssl/private/example.com.key
  owner: root:ssl-cert
  key_mode: "0640"                 # ключ читают службы из группы ssl-cert
  sudo: true
```

Права можно задать любые, восьмеричным числом; если они открывают ключ всем пользователям сервера, proberotator пишет
предупреждение в лог. Новые владелец и права применяются при установке следующего сертификата: уже стоящие файлы не меняются.

Хранилище ключей для Tomcat записывает сам proberotator, JDK и keytool на сервере не нужны; пароль берётся из
переменной, имя которой указано в `keystore_password_env`:

- `jks` с `keystore_mode: merge` (по умолчанию для jks): существующее хранилище открывается паролем, заменяется только
  запись с алиасом `keystore_alias` (по умолчанию имя сертификата), все остальные записи остаются, включая ключи со
  своими паролями и доверенные сертификаты. Несколько сертификатов могут жить в одном хранилище под разными алиасами.
  Если файла нет, он создаётся; если хранилище не открывается, оно не трогается, а деплой завершается ошибкой;
- `keystore_mode: replace` (единственный режим `pkcs12`): файл заменяется хранилищем только с этим сертификатом. Примеры в
[deployments/config.example.yml](deployments/config.example.yml).

### Kubernetes

- **агент в кластере** (рекомендуется): агент запускается подом ([deployments/kubernetes/agent.yaml](deployments/kubernetes/agent.yaml))
  с `kubernetes.in_cluster: true` и обращается к API-серверу со своим ServiceAccount: без kubectl, без ssh, без хоста
  вне кластера. Role в каждом namespace разрешает ему только `get` и `patch` нужных Secret по имени; `create` нужен
  лишь для первого создания отсутствующего Secret, и его можно убрать, если Secret создан заранее;
  Один под обслуживает все сертификаты из своего `agent.yml`, в любых namespace; на кластер хватает одного агента. На
  rotator у каждого такого сертификата есть цель `transport: agent` с одними и теми же `agent_id` и `token_env`;
- **kubectl на хосте**: по ssh или агентом на хосте с `kubectl` и kubeconfig, см. `kubectl` в настройках.

В обоих случаях Secret применяется server-side, поэтому закрытый ключ не попадает в аннотацию
`last-applied-configuration`. Ingress-контроллеры сами подхватывают изменения Secret; `restart` нужен приложениям,
которые читают сертификат при старте; неудачный перезапуск повторяется в следующем цикле.


#### Роли для namespace

Агент работает в namespace `proberotator` с ServiceAccount `proberotator-agent`
([deployments/kubernetes/agent.yaml](deployments/kubernetes/agent.yaml) создаёт их и роль для `web`). Каждому другому
namespace, где нужно обновлять Secret, нужны свои Role и RoleBinding; пример для Secret `shop-example-com-tls` в `shop`:

```sh
kubectl apply -f - <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: proberotator-agent
  namespace: shop
rules:
  # читать и обновлять только перечисленные Secret
  - apiGroups: [""]
    resources: [secrets]
    resourceNames: [shop-example-com-tls]
    verbs: [get, patch]
  # первое создание отсутствующего Secret, по имени не ограничивается; уберите, если Secret уже есть
  - apiGroups: [""]
    resources: [secrets]
    verbs: [create]
  # только если в agent.yml задан restart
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

Проверить, что агенту разрешено:

```sh
SA=system:serviceaccount:proberotator:proberotator-agent
kubectl auth can-i patch secrets/shop-example-com-tls -n shop --as=$SA   # yes
kubectl auth can-i patch secrets/other-tls -n shop --as=$SA              # no
kubectl auth can-i patch deployments/shop -n shop --as=$SA               # yes, только с правилом для restart
```

Чтобы обойтись без правила `create`, создайте Secret один раз с любым сертификатом, агент его заменит:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=placeholder \
  -keyout /tmp/tls.key -out /tmp/tls.crt
kubectl -n shop create secret tls shop-example-com-tls --cert=/tmp/tls.crt --key=/tmp/tls.key
rm /tmp/tls.key /tmp/tls.crt
```

Затем добавьте сертификат в `agent.yml` из ConfigMap (`namespace: shop`, `secret: shop-example-com-tls`), а на
rotator — цель `transport: agent` с `agent_id` и `token_env` этого агента. С `PROBEROTATOR_AGENT_REMOTE` всё это
описывается в самой цели, но Role и RoleBinding в кластере нужны всё равно.

## История

`run` и `daemon` ведут журнал изменений в `<storage>/history.jsonl`, по одному JSON-объекту на строку: `issued`
(сколько дней оставалось у отдаваемого сертификата, DNS-провайдер и аккаунт), `issue_failed`, `deployed` и
`deploy_failed` по каждому хосту, `redeployed` (доставлен сохранённый сертификат новее отдаваемого) и `agent_fetched`,
когда агент забрал сертификат у daemon. Хост, где сертификат уже стоял, цикл без изменений и `--dry-run` ничего не
пишут, так что файл растёт только при реальных изменениях. Ошибки записываются без секретов.

История ротируется по размеру: при `--history-max-size` (10 МБ) `history.jsonl` становится `history-<время utc>.jsonl`,
хранится не больше `--history-max-files` (10) старых файлов. `history` читает и старые файлы.

```sh
proberotator history                          # последние 50 событий
proberotator history --cert example --since 30d
proberotator history --since 2026-12-01 --limit 0 --json
```

## Метрики

`daemon` отдаёт на `/metrics`: `proberotator_cert_days_left`, `proberotator_cert_threshold_days`,
`proberotator_cert_ok`, `proberotator_cert_pending_targets`, `proberotator_issues_total`,
`proberotator_deploys_total`, `proberotator_last_cycle_success`, `proberotator_last_cycle_timestamp_seconds`.

## Диагностика

`--debug` (или `PROBEROTATOR_DEBUG=true`) включает отладочные логи; флаг можно ставить до или после команды:

```sh
proberotator run --dry-run --debug     # что ответил blackbox, что лежит в хранилище, что будет сделано
proberotator run --debug --cert example
proberotator agent --once --debug      # на целевом сервере
```

С `--debug` в логе видно:

- итоговые настройки команды, без токенов и паролей;
- что blackbox или prometheus ответил по каждой цели, сохранённый сертификат и хосты, куда он ещё не доставлен;
- командную строку lego и его собственный отладочный вывод (бинарнику передаётся `--log.level debug`);
- каждую команду, выполненную на хосте по ssh или локально, и каждый файл, записанный по sftp (путь, размер, права);
- запросы агентов к daemon с ответом: 200, 304 (не изменился), 401 (неверный токен), 404 (ещё не выпущен);
- запросы агента в кластере к API kubernetes с кодами ответа.

Закрытые ключи и токены в лог не попадают: ключи передаются по sftp или в теле запроса, а не в командной строке.

Лог пишется в stdout (под systemd это journald, у которого своя ротация). `--log-file` (`PROBEROTATOR_LOG_FILE`) пишет
его ещё и в файл с ротацией по размеру: `--log-max-size` (100 МБ), `--log-max-files` (5 старых файлов, сжатых gzip) и
`--log-max-age` (30 дней, 0 — хранить только по количеству):

```sh
proberotator daemon --log-file /var/log/proberotator/proberotator.log --log-max-size 50
```

## Разработка

```sh
make test   # с тестами в контейнерах (docker): sshd, pebble
go test -short ./...                                 # без контейнеров
PROBEROTATOR_TEST_LEGO=/path/to/lego go test ./...   # плюс тесты с бинарником lego
make lint
```
