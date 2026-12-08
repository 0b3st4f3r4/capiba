# Guia de Operação e Deploy — Capiba (Kubernetes Umbrella Helm & k3s)

Este guia descreve como empacotar, publicar via **Umbrella Helm Chart** no **Kubernetes** (incluindo testes locais ponta-a-ponta em **k3s**), fazer backup contínuo com **Litestream (GCS/S3)**, executar atualizações ETL em **CronJobs** e auditar criptograficamente o **Capiba**.

---

## 1. Arquitetura em Kubernetes (Umbrella Helm Chart)

O chart raiz `deploy/helm/capiba/` segue o padrão **Umbrella Chart** (`apiVersion: v2`), compartilhando PVC `ReadWriteOnce`, `Secret` de segredos criptográficos/Litestream/Gov.br e `ConfigMap` de replicação entre **3 subcharts locais**:

| Subchart / Camada | Responsabilidade | Recursos Principais |
|---|---|---|
| **Umbrella (`capiba`)** | Recursos compartilhados + testes pós-instalação | `PVC`, `Secret`, `ConfigMap` (`litestream.yml`), `Pod` `helm test` |
| **`charts/capiba-api`** | Servidor HTTP Axum, PWA Zero-Build, Hardening & Litestream | `ServiceAccount`, `Deployment` (`replicas: 1`, `strategy: Recreate`), `Service`, `Ingress`, `NetworkPolicy` |
| **`charts/capiba-etl`** | Ingestão inicial e sincronizações periódicas oficiais | `CronJob` Outcomes (`--sync-outcomes-all`), `CronJob` PNCP (`--sync-pncp`), `Job` bootstrap opcional |
| **`charts/capiba-backup`** | Auditoria contínua da cadeia SHA-256 e assinatura PQC | `CronJob` verificando `/api/ledger/verify` e `/api/ledger/anchors` |

### Invariantes Operacionais

- **Single-writer SQLite WAL (`replicas: 1` + `strategy: Recreate`)**: o `Deployment` do `capiba-api` mantém exatamente `1` réplica e estratégia `Recreate` sobre o PVC `ReadWriteOnce`, garantindo que o Pod antigo finalize com `PRAGMA wal_checkpoint(TRUNCATE)` (`terminationGracePeriodSeconds: 30`) antes de o novo Pod montar o volume.
- **Segurança de Pod**: execução estritamente não-root (`UID/GID 10001`, `fsGroup: 10001`, `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `automountServiceAccountToken: false`).
- **Afinidade para CronJobs ETL**: `capiba-etl` usa `podAffinity` preferencial para agendar no mesmo nó do `capiba-api` que segura o PVC `ReadWriteOnce`.

---

## 2. Variáveis de Ambiente & Values do Umbrella Chart

Em produção, **substitua obrigatoriamente** `global.secrets.salt` e `global.secrets.signingSeed` por valores aleatórios de alta entropia (mínimo 32 bytes em hex, ex.: `openssl rand -hex 32`), ou aponte `global.secrets.existingSecret` para um `Secret` pré-criado (ExternalSecrets / SealedSecrets).

### 2.1 Core, Hardening HTTP e Agendador (`global.env`)

| Chave em `values.yaml` | Variável de Ambiente | Padrão Prod (`values.yaml`) | Descrição |
|---|---|---|---|
| `global.env.dbPath` | `CAPIBA_DB_PATH` | `/app/data/capiba_brasil.db` | Caminho do SQLite WAL no PVC. |
| `global.env.staticDataDir` | `CAPIBA_STATIC_DATA_DIR` | `/app/data/static` | Diretório servido em `/static-data`. |
| `global.env.webDir` | `CAPIBA_WEB_DIR` | `/app/web` | Diretório do PWA estático zero-build. |
| `global.env.merkleAnchorPath` | `CAPIBA_MERKLE_ANCHOR_PATH` | `/app/data/merkle_anchors.jsonl` | Log append-only JSONL das âncoras Merkle PQC. |
| `global.env.hstsEnabled` | `CAPIBA_HSTS_ENABLED` | `"true"` | Emite `Strict-Transport-Security` (defina `"false"` em HTTP local no k3s). |
| `global.env.trustProxy` | `CAPIBA_TRUST_PROXY` | `"true"` | Lê `X-Forwarded-For` enviado pelo Ingress (Traefik/NGINX) no rate-limiting. |
| `global.env.rateLimitWritePerMin` | `CAPIBA_RATE_LIMIT_WRITE_PER_MIN` | `"60"` | Limite de escrita por IP em 60s (`0` desabilita). |
| `global.env.rateLimitReadPerMin` | `CAPIBA_RATE_LIMIT_READ_PER_MIN` | `"600"` | Limite de leitura por IP em 60s (`0` desabilita). |
| `global.env.etlCronHours` | `CAPIBA_ETL_CRON_HOURS` | `"0"` | Job interno opcional de reavaliação QSA + sincronização Lakehouse (`0` = usar CronJobs do `capiba-etl`). |
| `global.env.merkleAnchorHours` | `CAPIBA_MERKLE_ANCHOR_HOURS` | `"24"` | Frequência em horas de gravação de checkpoint Merkle PQC em JSONL. |
| `global.env.govbrAuthorizeUrl` | `CAPIBA_GOVBR_AUTHORIZE_URL` | `https://sso.acesso.gov.br/authorize` | Endpoint OIDC do Gov.br (`sso.staging.acesso.gov.br` em homologação). |

### 2.2 Variáveis Adicionais do Servidor, Lakehouse, Federação & IA (`.env.example`)

Além das chaves acima, o `capiba-api` suporta configuração declarativa (via `.env` ou ambiente do container) para segregação LGPD, Lakehouse, federação ativa e Assistente IA sob Harness Estocológico:

| Categoria | Variáveis Principais | Finalidade |
| :--- | :--- | :--- |
| **Cofre LGPD & Segurança** | `CAPIBA_IDENTITY_DB_PATH`, `CAPIBA_IDENTITY_PEPPER`, `CAPIBA_ALLOW_INSECURE_DEV_SECRETS`, `CAPIBA_TRUSTED_IDP_PUBKEYS`, `CAPIBA_OPERATOR_PUBKEYS`, `CAPIBA_REQUEST_TIMEOUT_SECS` | Isola `capiba_identity.db` (somente em `primary`/`idp`), exige segredos fortes fora de loopback, define chaves confiáveis da federação e timeout HTTP global (padrão `60s`). |
| **Pools SQLite & PostgreSQL** | `CAPIBA_SQLITE_READ_POOL_MAX`, `CAPIBA_PG_POOL_MAX_SIZE`, `--no-default-features --features postgres` | Controla pool de leitura SQLite (padrão `8`) e `deadpool-postgres` (padrão `16`), além de permitir binários PG-only sem `rusqlite`/`libsqlite3-sys`. |
| **Lakehouse & Corpus** | `CAPIBA_LAKEHOUSE_DIR`, `CAPIBA_CORPUS_BUNDLE_DIR`, `CAPIBA_STATIC_GEOJSON_URL`, `CAPIBA_BACKUP_DIR`, `CAPIBA_BRONZE_S3_BUCKET`, `CAPIBA_BRONZE_S3_REGION`, `CAPIBA_BRONZE_S3_ENDPOINT`, `CAPIBA_BRONZE_S3_PREFIX` | Diretório Bronze/Iceberg/PMTiles/CSR/Vetorial, pacote portátil de corpus, snapshots no shutdown e Bronze CAS opcional em S3/R2/MinIO (compilar com `--features s3-object-store`). |
| **Federação & Solar** | `CAPIBA_ENV`, `CAPIBA_NODE_ROLE`, `CAPIBA_NODE_ID`, `CAPIBA_CUSTODY_PATH`, `CAPIBA_FEDERATION_PEERS`, `CAPIBA_S2_SYNC_INTERVAL_SECS`, `CAPIBA_SOLAR_POLL_INTERVAL_SECS` | Papel cibernético, caminho `redb` (`capiba_custody.redb`), pares FROST, replicação S2 e watchdog solar. |
| **IA & Embeddings (Opcional)** | `CAPIBA_LLM_PROVIDER`, `CAPIBA_LLM_API_KEY` / `DEEPSEEK_API_KEY`, `CAPIBA_LLM_MODEL`, `CAPIBA_LLM_BASE_URL`, `CAPIBA_ALLOW_LOCAL_LLM`, `CAPIBA_EMBEDDING_*` | Proxy seguro do Assistente IA (`POST /api/assistant/ask`) e embedder opcional para busca híbrida vetorial no Lakehouse. |

Cabeçalhos aplicados por `crates/capiba-api/src/security.rs` em **todas as respostas**:
- `Content-Security-Policy`: `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy: camera=(), microphone=(), payment=(), geolocation=(self)`.

---

## 3. Testes de Integração Locais no k3s

O repositório inclui `deploy/helm/capiba/values-k3s.yaml` e o script automatizado `deploy/k3s/integration-test.sh`.

```bash
# 1. Garanta que o serviço k3s está ativo e seu usuário tem acesso ao kubeconfig
sudo systemctl start k3s
sudo systemctl status k3s --no-pager

# Copie o kubeconfig do k3s (0600 root:root) para ~/.kube/config na primeira vez
mkdir -p ~/.kube
sudo cp /etc/rancher/k3s/k3s.yaml ~/.kube/config
sudo chown "$(id -u):$(id -g)" ~/.kube/config
chmod 600 ~/.kube/config

# 2. Execute o fluxo completo:
#    - docker build -t capiba:k3s-test .
#    - docker save | k3s ctr images import (sem registry externo)
#    - helm dependency update + helm lint (values-k3s.yaml)
#    - helm upgrade --install no namespace capiba-k3s-test (com initContainer offline no PVC)
#    - helm test (1ª rodada) -> kubectl rollout restart -> helm test (2ª rodada pós-restart)
#    - limpeza automática do namespace de teste (passe --keep para inspecionar)
./deploy/k3s/integration-test.sh
```

Se a imagem `capiba:k3s-test` já estiver construída, passe `--skip-build`:

```bash
./deploy/k3s/integration-test.sh --skip-build
```

---

## 4. Deploy em Produção (Cluster Kubernetes + Ingress TLS)

### 4.1 Build, validação e instalação

```bash
# 1. Construa e publique a imagem multi-stage em seu registry
docker build -t registry.exemplo.org.br/capiba/capiba:0.1.0 .
docker push registry.exemplo.org.br/capiba/capiba:0.1.0

# 2. Crie namespace e Secret seguro (ou passe global.secrets.* via Helm)
kubectl create namespace capiba
kubectl -n capiba create secret generic capiba-secrets \
  --from-literal=CAPIBA_SALT="$(openssl rand -hex 32)" \
  --from-literal=CAPIBA_SIGNING_SEED="$(openssl rand -hex 32)"

# 3. Atualize os subcharts locais e instale o Umbrella Chart
helm dependency update deploy/helm/capiba
helm upgrade --install capiba deploy/helm/capiba \
  --namespace capiba \
  --set global.image.repository=registry.exemplo.org.br/capiba/capiba \
  --set global.image.tag=0.1.0 \
  --set global.secrets.existingSecret=capiba-secrets \
  --set capiba-api.ingress.enabled=true \
  --set capiba-api.ingress.className=nginx \
  --set capiba-api.ingress.hosts[0].host=capiba.exemplo.org.br \
  --set "capiba-api.ingress.hosts[0].paths[0].path=/" \
  --set "capiba-api.ingress.hosts[0].paths[0].pathType=Prefix" \
  --wait

# 4. Execute o hook de teste dentro do cluster
helm test capiba -n capiba --logs
```

### 4.2 Carga Inicial Nacional (`--brasil`) via Job ou `kubectl exec`

```bash
# Opção A: habilitar o Job de bootstrap do subchart capiba-etl
helm upgrade capiba deploy/helm/capiba -n capiba --reuse-values \
  --set capiba-etl.bootstrapJob.enabled=true

# Opção B: executar pontualmente no volume compartilhado
kubectl -n capiba exec deploy/capiba-capiba-api -- \
  capiba-etl --brasil --db-path /app/data/capiba_brasil.db --static-dir /app/data/static
```

Para agendar atualizações recorrentes no cluster, ative os CronJobs do `capiba-etl`:

```bash
helm upgrade capiba deploy/helm/capiba -n capiba --reuse-values \
  --set capiba-etl.cronjobs.outcomes.enabled=true \
  --set capiba-etl.cronjobs.pncp.enabled=true \
  --set capiba-etl.cronjobs.pncp.uf=PE
```

---

## 5. Backup Contínuo e Disaster Recovery com Litestream (GCS / S3)

No Kubernetes, a imagem já embute o `litestream v0.3` e o `deploy/entrypoint.sh` gerencia restauração e replicação WAL sem exigir sidecar concorrente:

1. Defina `global.litestream.enabled=true` e informe no Secret `CAPIBA_LITESTREAM_REPLICA_URL` (`gcs://meu-bucket/capiba_brasil.db` ou `s3://meu-bucket/capiba_brasil.db`, mais credenciais `LITESTREAM_ACCESS_KEY_ID` / `LITESTREAM_SECRET_ACCESS_KEY` ou Workload Identity).
2. No boot de um PVC vazio, `entrypoint.sh` executa `litestream restore -if-db-not-exists -if-replica-exists` e envolve `capiba-api` com `exec litestream replicate -exec "capiba-api"`.
3. No `SIGTERM`, o `Litestream` repassa o sinal ao `capiba-api`, que executa `PRAGMA wal_checkpoint(TRUNCATE)` dentro dos `30s` de `terminationGracePeriodSeconds`.

---

## 6. Gov.br (OIDC) e Auditoria Externa das Âncoras Merkle PQC

### 6.1 Login Único Gov.br (OIDC + PKCE) e 2FA por E-mail

O **login soberano por CPF único / e-mail (Argon2id + HMAC)** com verificação em 2 fatores por código OTP de 6 dígitos permanece sempre ativo (`sovereign_cpf_always_enabled: true`). Para habilitar também o **Login Único Gov.br (OAuth2/OIDC com PKCE S256)**:

1. Preencha `CAPIBA_GOVBR_CLIENT_ID`, `CAPIBA_GOVBR_CLIENT_SECRET` (se cliente confidencial) e `CAPIBA_GOVBR_REDIRECT_URI` (apontando para `https://<seu-dominio>/api/auth/govbr/callback`) no `.env` ou `Secret`.
2. O fluxo utiliza `GET /api/auth/govbr/start` → autorização em `sso.acesso.gov.br` (`PKCE S256` + `state` + `nonce`) → `GET /api/auth/govbr/callback` → sessão imediata (se CPF/sub já cadastrado) ou pré-cadastro (`GET /api/auth/govbr/pending` + `POST /api/auth/govbr/complete-registration`) para escolha do território.
3. Para entrega dos códigos 2FA por e-mail em produção, configure **`CAPIBA_SMTP_HOST`/`CAPIBA_SMTP_PORT`/`CAPIBA_SMTP_USERNAME`/`CAPIBA_SMTP_PASSWORD`** (STARTTLS/TLS) ou **`CAPIBA_EMAIL_WEBHOOK_URL`**.
4. Valide a configuração sem expor segredos:

```bash
kubectl -n capiba exec deploy/capiba-capiba-api -- curl -fsS http://127.0.0.1:8000/api/auth/govbr/config
```

### 6.2 Verificação independente das âncoras `ed25519+ml-dsa-65`

Com `CAPIBA_MERKLE_ANCHOR_HOURS > 0`, cada novo checkpoint Merkle é assinado em modo híbrido pós-quântico (`Ed25519` + `NIST FIPS 204 ML-DSA-65`) e anexado em `data/merkle_anchors.jsonl`. O manifesto completo é publicado em:

```bash
curl -fsS https://capiba.exemplo.org.br/api/ledger/anchors
curl -fsS https://capiba.exemplo.org.br/api/ledger/verify
```

Um observatório externo deve fixar `public_key.key_fingerprint_sha256` na primeira leitura e verificar periodicamente a continuidade monotônica de `seq_end` / `merkle_root` além das duas assinaturas sobre `signed_message`.

---

## 7. Integração Contínua (`.github/workflows/ci.yml`)

Todo `push` em `main` e `pull_request` executa automaticamente:
1. `cargo check -p capiba-core --target wasm32-unknown-unknown` (`#![no_std]`, zero floats);
2. `cargo clippy --workspace --all-targets -- -D warnings` (cobrindo todos os 8 crates);
3. `cargo test --workspace`;
4. `node --check` em `web/app.js`, `web/sw.js`, `web/offline-queue.js` e `web/js/*.js`;
5. `bash -n deploy/entrypoint.sh deploy/k3s/integration-test.sh deploy/vps-br/setup.sh deploy/vps-br/render-cloud-init.sh deploy/vps-br/swap-traffic.sh deploy/vps-br/gen-mtls-certs.sh`;
6. `helm dependency build deploy/helm/capiba`, `helm lint` e `helm template` (produção + `values-k3s.yaml`) com validação YAML de todos os manifestos renderizados.

---

## 8. Deploy do Frontend PWA via GitHub Pages (`capiba.org`)

O workflow [`.github/workflows/pages.yml`](../.github/workflows/pages.yml) publica o frontend PWA zero-build (`web/`) no **GitHub Pages** sob demanda via `workflow_dispatch` manual (o gatilho automático de `push` está comentado por padrão no workflow), montando `_site/` com `.nojekyll` e `CNAME` (`capiba.org` por padrão, sobrescrevível pela variável `CAPIBA_PAGES_CNAME`).

### 8.1 Configuração de DNS para `capiba.org`

Aponte o domínio raiz (`capiba.org`) e o subdomínio `www` para os servidores do GitHub Pages:

- **Registros `A` (domínio apex `capiba.org`)**:
  - `185.199.108.153`
  - `185.199.109.153`
  - `185.199.110.153`
  - `185.199.111.153`
- **Registros `AAAA` (IPv6 para `capiba.org`, opcional/recomendado)**:
  - `2606:50c0:8000::153`
  - `2606:50c0:8001::153`
  - `2606:50c0:8002::153`
  - `2606:50c0:8003::153`
- **Registro `CNAME` (`www.capiba.org`)**:
  - `0b3st4f3r4.github.io`

Após a propagação do DNS, ative **Enforce HTTPS** nas configurações do GitHub Pages (`Settings -> Pages`).

### 8.2 Conexão com o Backend `capiba-api`

Por padrão (`web/js/runtime-config.js` com `apiBaseUrl: ""`), o PWA usa a mesma origem em que é servido (ideal quando servido diretamente pelo próprio `capiba-api`). Ao hospedar a interface estática em `https://capiba.org` via GitHub Pages e a API Rust/Axum em outro host (por exemplo `https://api.capiba.org`):

1. Defina a variável de repositório Actions **`CAPIBA_API_BASE_URL`** (em `Settings -> Secrets and variables -> Actions -> Variables`) com a URL base pública da API (ex.: `https://api.capiba.org`). O workflow gera `_site/js/runtime-config.js` sem adicionar scripts inline, preservando a CSP estrita.
2. Recomenda-se usar um subdomínio do mesmo site (`https://api.capiba.org`) com TLS (`CAPIBA_HSTS_ENABLED=true`), garantindo compatibilidade com o cookie de sessão `HttpOnly; SameSite=Strict`.
3. O `capiba-api` já inclui `https://capiba.org` e `https://www.capiba.org` em `DEFAULT_ALLOWED_ORIGINS` (`crates/capiba-api/src/security.rs`), podendo ser customizado via `CAPIBA_ALLOWED_ORIGINS`.

---

## 9. Deploy 100% Nacional Ponta a Ponta (VPS Brasileira + Docker Compose + Caddy + S3 Nacional)

Para operar **frontend PWA (`web/`), backend (`capiba-api`), TLS e backups 100% em território e jurisdição brasileiros** (ex.: **Magalu Cloud**, **SaveInCloud**, **Locaweb Cloud**, **KingHost** ou **EVEO**), sem depender de GitHub Pages ou nuvens estrangeiras, utilize [`docker-compose.yml`](../docker-compose.yml), [`deploy/Caddyfile`](../deploy/Caddyfile) e [`deploy/vps-br/setup.sh`](../deploy/vps-br/setup.sh).

### 9.1 Arquitetura Same-Origin

- **Caddy** termina TLS automático (Let's Encrypt) para `capiba.org` (e redireciona `www.capiba.org` → `https://capiba.org`), encaminhando todo o tráfego para `capiba-api:8000` (que serve o PWA `web/`, `/static-data` e `/api/*` na mesma origem, sem necessidade de CORS entre domínios nem risco de bloqueio de cookies `SameSite=Strict`).
- **Volume persistente único (`capiba_data`)**: armazena `capiba_brasil.db`, `capiba_identity.db`, `merkle_anchors.jsonl` e `static/`.

### 9.2 DNS para operação 100% nacional

Aponte o domínio diretamente para o IPv4 da VPS no Brasil (e desative o GitHub Pages se tiver sido habilitado anteriormente):

- **Registro `A` (`capiba.org`)** → IPv4 público da VM brasileira
- **Registro `CNAME` (`www.capiba.org`)** → `capiba.org`

Libere apenas as portas `22` (SSH por chave), `80` e `443` (TCP/UDP para HTTP/HTTPS/HTTP3) no firewall da nuvem/VPS.

### 9.3 Provisionamento em 1 comando

Na VPS Linux (Ubuntu/Debian com Docker + Docker Compose + OpenSSL):

```bash
git clone https://github.com/0b3st4f3r4/capiba.git
cd capiba
./deploy/vps-br/setup.sh --domain capiba.org
```

Na primeira execução, `setup.sh` cria `.env` (permissão `600`) a partir de `.env.example` com segredos criptográficos gerados via `openssl rand -hex 32` (`CAPIBA_SALT`, `CAPIBA_IDENTITY_PEPPER`, `CAPIBA_SIGNING_SEED`), constrói a imagem Docker, executa `capiba-etl --brasil` no volume persistente e sobe `capiba-api` + `caddy`.

### 9.4 Backup contínuo em Object Storage S3 Nacional (Litestream)

Para replicar continuamente **ambos** os bancos SQLite WAL (`capiba_brasil.db` e `capiba_identity.db`) para um bucket S3 brasileiro (como **Magalu Cloud Object Storage** ou **SaveInCloud Storin**), preencha no `.env` antes de subir (ou reinicie com `docker compose up -d`):

```env
CAPIBA_LITESTREAM_S3_BUCKET=capiba-backups-br
CAPIBA_LITESTREAM_S3_ENDPOINT=https://br-se1.magaluobjects.com
CAPIBA_LITESTREAM_S3_REGION=br-se1
CAPIBA_LITESTREAM_S3_PREFIX=capiba
LITESTREAM_ACCESS_KEY_ID=sua-access-key
LITESTREAM_SECRET_ACCESS_KEY=sua-secret-key
```

Quando `CAPIBA_LITESTREAM_S3_BUCKET` e `CAPIBA_LITESTREAM_S3_ENDPOINT` estão definidos, [`deploy/entrypoint.sh`](../deploy/entrypoint.sh) usa automaticamente [`deploy/litestream-s3-nacional.yml`](../deploy/litestream-s3-nacional.yml) para restaurar ambos os bancos (caso o volume esteja vazio) e replicar o WAL continuamente.

### 9.5 Atualizações periódicas do ETL via `cron` no host

Agende no `crontab` do servidor (ex.: madrugada no horário de Brasília):

```cron
# Resultados sociais (IDEB / SIM / IBGE) — domingos às 04:30
30 4 * * 0 cd /opt/capiba && docker compose --profile etl run --rm capiba-etl --sync-outcomes-all --db-path /app/data/capiba_brasil.db --static-dir /app/data/static >> /var/log/capiba-etl.log 2>&1

# Contratos PNCP + QSA — diário às 03:00
0 3 * * * cd /opt/capiba && docker compose --profile etl run --rm capiba-etl --sync-pncp --db-path /app/data/capiba_brasil.db --static-dir /app/data/static >> /var/log/capiba-etl.log 2>&1
```

### 9.6 Automação DevOps com OpenTofu + GitHub Actions (`capiba-org-*`)

Para criar ou recriar instâncias `capiba-org-*` (ex.: `capiba-org-01`) na **Magalu Cloud** já provisionadas com firewall, Docker, `.env`, TLS Caddy, Litestream S3 nacional e `cron` do ETL sem nenhuma configuração manual:

1. **Módulo OpenTofu (`deploy/tofu/magalu-cloud/`)**:
   - Provisiona `mgc_network_security_groups` + regras (`22/tcp`, `80/tcp`, `443/tcp+udp`), chave SSH opcional (`mgc_ssh_keys`) e `mgc_virtual_machine_instances` com `user_data` renderizado a partir de [`deploy/vps-br/cloud-init.yaml.tpl`](../deploy/vps-br/cloud-init.yaml.tpl).
   - Armazena o estado remoto (`terraform.tfstate`) em um bucket do **Magalu Cloud Object Storage** (`backend "s3"`, conforme [`backend.hcl.example`](../deploy/tofu/magalu-cloud/backend.hcl.example)).
2. **Workflow GitHub Actions ([`.github/workflows/infra-tofu.yml`](../.github/workflows/infra-tofu.yml))**:
   - Em `pull_request`, valida `tofu fmt -check`, `tofu init -backend=false` e `tofu validate`.
   - Em `workflow_dispatch`, executa `validate`, `plan`, `apply`, `replace-vm` ou `destroy` usando o environment selecionado `${{ inputs.environment }}` (`dev`, `uat`, `pre-prod`, `prod`, `replica-ne`, `guardian`).
   - **Secrets obrigatórios**: `MGC_API_KEY`, `TOFU_STATE_BUCKET`, `TOFU_STATE_ACCESS_KEY`, `TOFU_STATE_SECRET_KEY`, `CAPIBA_SALT`, `CAPIBA_SIGNING_SEED` (além de `CAPIBA_IDENTITY_PEPPER` **apenas** quando `node_role` for `primary` ou `idp`, e `MGC_SSH_PUBLIC_KEY` caso não informe `vars.MGC_SSH_KEY_NAME`).
   - **Secrets/Variables opcionais**: `CAPIBA_TRUSTED_IDP_PUBKEYS`, `CAPIBA_MTLS_ALLOWED_FINGERPRINTS`, `CAPIBA_STATIC_GEOJSON_URL`, `CAPIBA_SMTP_*` / `CAPIBA_EMAIL_WEBHOOK_*`, `CAPIBA_GOVBR_*`, `CAPIBA_LITESTREAM_S3_*`, `LITESTREAM_ACCESS_KEY_ID`, `LITESTREAM_SECRET_ACCESS_KEY`, `CAPIBA_DOMAIN`, `CAPIBA_IMAGE`.
3. **Renderização local de `user-data` (sem OpenTofu)**:
   - Execute `./deploy/vps-br/render-cloud-init.sh --env-file .env --environment dev --node-role primary --domain dev.capiba.org` para gerar o YAML e o `.b64` prontos para `mgc` CLI ou painel web.

### 9.7 Ambientes Isolados & Topologia Federada P0–P3 (`envs/*.tfvars`) — Desligados por Padrão

Todos os arquivos em [`deploy/tofu/magalu-cloud/envs/`](../deploy/tofu/magalu-cloud/envs/) iniciam com **`enabled = false`** (0 VMs provisionadas e custo zero na primeira configuração):

| Ambiente / Perfil | Arquivo `.tfvars` | Papel (`CAPIBA_NODE_ROLE`) | Flavor / Região | ETL inicial | Uso principal |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `dev` | `envs/dev.tfvars` | `primary` | `BV1-1-10` (`br-se1`) | `offline` | Desenvolvimento isolado na nuvem (`dev.capiba.org`) |
| `uat` | `envs/uat.tfvars` | `primary` | `BV1-1-10` (`br-se1`) | `offline` | Testes E2E e homologação (`uat.capiba.org`) |
| `pre-prod` | `envs/pre-prod.tfvars` | `primary` | `BV2-2-40` (`br-se1`) | `brasil` | Validação final e alvo de canary/cutover (`pre-prod.capiba.org`) |
| `prod` | `envs/prod.tfvars` | `primary` | `BV2-2-40` (`br-se1`) | `brasil` | Produção cidadã primária (`capiba.org`) |
| `replica-ne` | `envs/replica-ne.tfvars` | `read_replica` | `BV1-1-10` (`br-ne1`) | `skip` | Réplica somente-leitura Nordeste sem `capiba_identity.db` (`ne.capiba.org`) |
| `guardian` | `envs/guardian.tfvars` | `frost_guardian` | `BV1-1-10` (`br-se1`) | `skip` | Nó guardião FROST + ML-DSA-65 para quórum P3 (`guardian.capiba.org`) |

Papéis aceitos em `CAPIBA_NODE_ROLE`: `primary`, `idp`, `read_replica`, `regional_s1`, `partner_s1`, `frost_guardian` e `etl_worker`.
- **Desacoplamento de IdP (P1)**: somente `primary` e `idp` abrem `capiba_identity.db` e exigem `CAPIBA_IDENTITY_PEPPER`; os demais papéis verificam passes territoriais contra `CAPIBA_TRUSTED_IDP_PUBKEYS`.
- **Cron de ETL exclusivo de `prod` + papel ETL**: `cloud-init.yaml.tpl` instala `/etc/cron.d/capiba-etl` apenas quando `CAPIBA_ENV=prod` e `CAPIBA_NODE_ROLE` é `primary` ou `etl_worker` (eliminando duplicidade em `pre-prod` e réplicas).
- **Bootstrap GeoJSON & Corpus Bundle**: se `/app/data/static` estiver sem arquivos `.geojson` após o `litestream restore`, `deploy/entrypoint.sh` baixa automaticamente o pacote opcional `static-geojson.zip` do S3 nacional (ou `CAPIBA_STATIC_GEOJSON_URL`), e suporta `--apply-corpus-bundle` / `CAPIBA_CORPUS_BUNDLE_DIR`. O snapshot atômico de custódia/âncoras no shutdown grava em `CAPIBA_BACKUP_DIR` (`/app/data/backups`).

Cada ambiente possui estado OpenTofu isolado no S3 (`tofu/<environment>/terraform.tfstate`) e `environment` próprio no GitHub Actions ([`.github/workflows/infra-tofu.yml`](../.github/workflows/infra-tofu.yml)). Para ligar um ambiente específico manualmente via `workflow_dispatch`, selecione o `environment`, marque `enabled = true` e escolha `action = apply`. Para desligá-lo novamente mantendo custo zero, execute `action = apply` com `enabled = false` (ou `action = destroy`).

### 9.8 Swapping de Leituras Canary & Cutover Blue-Green (`prod` ↔ `pre-prod`)

1. **Canary seguro apenas para leituras (`canary-reads`, padrão)**: [`deploy/Caddyfile.canary`](../deploy/Caddyfile.canary) define `@reads { method GET HEAD OPTIONS; not path /api/auth/* }` com `lb_policy weighted_round_robin` e `header_up Host {upstream_hostport}` para SNI/vhost em upstreams HTTPS externos, mantendo todas as mutações (`POST/PUT/PATCH/DELETE`) e `/api/auth/*` fixas no writer local (`capiba-api:8000`).
2. **Cutover completo sem split-brain (`blue-green-cutover`)**: congela escritas parando o `capiba-api` blue (`SIGTERM` -> snapshot de custódia/âncoras + `PRAGMA wal_checkpoint(TRUNCATE)`), aguarda sincronização Litestream e promove o Caddy para o alvo green.

```bash
# 1. Validar plano canary-reads sem aplicar (dry-run)
./deploy/vps-br/swap-traffic.sh --mode canary-reads --percent 10 --preprod-upstream https://pre-prod.capiba.org --dry-run

# 2. Subir tráfego de leituras gradualmente após verificar /api/health e /api/ledger/verify
./deploy/vps-br/swap-traffic.sh --percent 10 --preprod-upstream https://pre-prod.capiba.org
./deploy/vps-br/swap-traffic.sh --percent 50

# 3. Cutover blue-green completo (freeze -> checkpoint -> sync -> promote)
./deploy/vps-br/swap-traffic.sh --mode blue-green-cutover --preprod-upstream https://pre-prod.capiba.org --dry-run
./deploy/vps-br/swap-traffic.sh --mode blue-green-cutover --preprod-upstream https://pre-prod.capiba.org

# Rollback instantâneo (100% volta para prod local)
./deploy/vps-br/swap-traffic.sh --percent 0
```

O mesmo ajuste pode ser feito declarativamente pelo workflow `infra-tofu.yml` informando `canary_weight_percent` (`0`..`100`) e `preprod_upstream`.

### 9.9 Federação mTLS sobre HTTPS (`:8443` / `fed.<domínio>`)

Para autenticar comunicação S2 (outbox/events) e P3 (cerimônias FROST/governança) entre nós com mTLS sobre HTTPS:

1. **Gerar CA raiz da federação e certificados por nó** (`extendedKeyUsage = serverAuth,clientAuth`, SAN DNS/IP + relatório de fingerprints SHA-256):

```bash
./deploy/vps-br/gen-mtls-certs.sh --out-dir ./certs/mtls --domain capiba.org --nodes primary,idp,replica-ne,guardian-1
```

2. **Configurar o nó no `.env`** (usando [`deploy/Caddyfile.mtls`](../deploy/Caddyfile.mtls), que exige `client_auth { mode require_and_verify }`, remove qualquer `X-Capiba-Mtls-*` enviado pelo cliente e injeta `X-Capiba-Mtls-Subject` / `X-Capiba-Mtls-Fingerprint` confiáveis para `capiba-api:8000`):

```env
CAPIBA_CADDYFILE=./deploy/Caddyfile.mtls
CAPIBA_MTLS_DIR=./certs/mtls/nodes/primary
CAPIBA_MTLS_REQUIRED=true
CAPIBA_MTLS_CA_CERT_PATH=/etc/capiba/mtls/ca.crt
CAPIBA_MTLS_CLIENT_CERT_PATH=/etc/capiba/mtls/node.crt
CAPIBA_MTLS_CLIENT_KEY_PATH=/etc/capiba/mtls/node.key
CAPIBA_MTLS_ALLOWED_FINGERPRINTS=<fp_node_1>,<fp_node_2>
```

Quando `CAPIBA_MTLS_DIR` não está definido, `docker-compose.yml` monta `./deploy/mtls-empty:/etc/capiba/mtls:ro` para manter o boot funcional sem mTLS.

### 9.10 Otimizações Avançadas de RAM e Disco

1. **Binário Rust enxuto (`Cargo.toml` `[profile.release]`)**: `opt-level = "z"`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"` e `panic = "abort"`, reduzindo tamanho do executável/imagem Docker e páginas de código residentes.
2. **Alocador glibc & Runtime Tokio (`CAPIBA_WORKER_THREADS`, `CAPIBA_MAX_BLOCKING_THREADS`, `MALLOC_ARENA_MAX=2`)**: limita arenas da glibc e reduz o pool de threads bloqueantes do Tokio de `512` (padrão) para `8` (`low_memory_profile`) ou `16` (`prod`), preservando o stack padrão necessário ao `ML-DSA-65`.
3. **SQLite em disco e RAM (`crates/capiba-store/src/db.rs`)**: `PRAGMA cache_size` negativo em KB (`CAPIBA_SQLITE_CACHE_KB`, padrão `2048` / `1024` em low-mem), `PRAGMA mmap_size = 0` (evita mapear centenas de MB na RSS), `PRAGMA temp_store = FILE`, `PRAGMA wal_autocheckpoint = 1000`, `PRAGMA journal_size_limit` limitado (`8 MB`–`16 MB`) e `PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE);` no graceful shutdown.
4. **Containers Docker (`Dockerfile` + `docker-compose.yml`)**: `init: true`, `read_only: true` + `tmpfs` `/tmp` limitado, `mem_limit`/`memswap_limit`/`pids_limit`, remoção de `/usr/share/doc` e `/usr/share/man` na imagem e rotação de logs `json-file` (`10m` × `3`).
5. **Host Linux (`cloud-init.yaml.tpl`)**: `zram-tools` (50% da RAM comprimida em `zstd` com fallback `lz4`), `journald` limitado a `100M` / `7 dias`, rotação global no `/etc/docker/daemon.json` e poda semanal automática de imagens/builders Docker não utilizados (`/etc/cron.d/capiba-maintenance`).

---

## 10. Backend OLTP Alternativo em PostgreSQL 16+ (Alta Escala MVCC)

Por padrão, o `capiba-api` utiliza **SQLite WAL** (`CAPIBA_OLTP_BACKEND=sqlite`), com zero dependências externas. Para implantações com múltiplos gravadores concorrentes ou separação dedicada de banco cívico × cofre LGPD em **PostgreSQL 16+**:

1. Compile o binário com a feature `postgres`:
   ```bash
   cargo build --release -p capiba-api --features postgres
   ```
2. Configure o `.env` apontando os dois bancos fisicamente segregados (equivalentes a `sql/schema_postgres.sql` e `sql/identity_schema_postgres.sql`):
   ```env
   CAPIBA_OLTP_BACKEND=postgres
   CAPIBA_DATABASE_URL=postgres://capiba:SEGREDO@postgres.interno:5432/capiba_civic
   CAPIBA_IDENTITY_DATABASE_URL=postgres://capiba:SEGREDO@postgres-pii.interno:5432/capiba_identity
   ```
3. No boot, `capiba-api` inicializa idempotentemente os schemas PostgreSQL (exceto quando `CAPIBA_NODE_ROLE=read_replica`, onde `CAPIBA_IDENTITY_DATABASE_URL` não é exigida e escritas são recusadas).

---

## 11. Governança de Fork Pacífico (Cláusula Pétrea IV), Rotação PQC e Auditoria Multi-Modelo

### 11.1 Fork Pacífico Independente (`ForkManifest` + `corpus_bundle` sem cofre de identidade)

Qualquer coletivo, conselho setorial ou município pode clonar dados públicos e séries estocológicas de um nó Capiba sem jamais herdar o banco privado de cidadãos (`identity_vault.db` / `CAPIBA_IDENTITY_DATABASE_URL`):

1. **Obter manifestos assinados e inteiros no nó de origem (`POST /api/federation/fork-manifest` + `GET /api/lakehouse/manifest`):**
   - Chame `POST /api/federation/fork-manifest` com `{"fork_id":"...","reason":"...","apply_refusal":false}` para obter o `ForkManifest` assinado por `ed25519+ml-dsa-65`, e `GET /api/lakehouse/manifest` para conferir o `manifest_sha256_hex` do lakehouse público.
   - Anote a chave pública exibida (`CAPIBA_TRUSTED_CORPUS_PUBKEYS`) via `GET /api/crypto/public-key` para validação estrita no nó destino.
2. **Exportar apenas o corpus público cívico (zero PII):**
   ```bash
   cargo run -p capiba-etl -- --export-corpus-bundle /srv/capiba/fork_bundle
   ```
   O pacote gerado exclui tabelas de `identity`, relatos locais em apuração e qualquer segredo HMAC/Argon2id.
3. **Subir o nó fork independente com identidade e sementes próprias:**
   - Gere novas variáveis exclusivas para o nó fork (`CAPIBA_NODE_ID`, `CAPIBA_SIGNING_SEED`, `CAPIBA_IDENTITY_PEPPER`, `CAPIBA_SALT`) e um `identity_vault.db` limpo.
   - Aplique o corpus verificando criptograficamente a assinatura PQC de origem:
     ```bash
     CAPIBA_TRUSTED_CORPUS_PUBKEYS='[...JSON de /api/crypto/public-key do nó de origem...]' \
       cargo run -p capiba-etl -- --apply-corpus-bundle /srv/capiba/fork_bundle
     ```
   - Em seguida, valide `GET /api/health` e `GET /api/ledger/verify?full=true` no novo nó.

### 11.2 Rotação Multi-Época de Chaves PQC (`ed25519+ml-dsa-65`) e Embeddings Locais (`EVO-B13`)

- **Rotação de chave PQC com continuidade histórica:** registre a janela de sequências da época anterior (`valid_from_seq..valid_until_seq`) e a nova época no `audit_ledger` (`event_type = 'pqc_signing_key_epoch'`). A verificação completa em `GET /api/ledger/verify?full=true` e `GET /api/vault/verify/{seal_id}` resolve automaticamente chaves históricas registradas e continua recusando assinaturas de chaves não registradas.
- **Perfil opcional de embeddings semânticos locais:** configure `CAPIBA_EMBEDDING_PROFILE=ollama_nomic` (ou `ollama_bge_m3` / `lmstudio_local`) quando quiser substituir o fallback lexical (`DeterministicHashEmbedder`) sem enviar documentos para nuvem externa. Quando o `EmbeddingSpec` mudar em relação ao `manifest.json`, `ParquetVectorStore::detect_reindex_needed` sinaliza `reindex_required: true` até a execução explícita da reindexação (`reindex_collection_sync`).

### 11.3 Perfil de Auditoria Adversarial Cruzada Multi-Modelo (`LlmProvider`)

Operadores podem parear provedores heterogêneos já homologados em `crates/capiba-api/src/llm.rs` (por exemplo, consulta primária via nuvem configurada + revisão contraditória local em `ollama` ou `lmstudio`):

1. Execute o parecer primário no harness preservando as 4 travas estocológicas (zero PII, `NoGroundedEvidence -> FdeState::Neither`, `rank_ordinal` não cardinal e travamento estrito de `EmbeddingSpec`).
2. Submeta os mesmos `SanitizedVectorChunk`s e referências verificadas a um segundo `LlmProvider` independente (ex.: `ollama` local soberano) exigindo identificação de lacunas documentais e contradições.
3. Preserve o falsificador determinístico e as ressalvas metodológicas imutáveis no dossiê final, sem nunca alterar os índices determinísticos `s_vital`, `s_epi` ou `s_gov`.
