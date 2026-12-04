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
| `global.env.etlCronHours` | `CAPIBA_ETL_CRON_HOURS` | `"0"` | Job interno opcional de reavaliação QSA (`0` = usar CronJobs do `capiba-etl`). |
| `global.env.merkleAnchorHours` | `CAPIBA_MERKLE_ANCHOR_HOURS` | `"24"` | Frequência em horas de gravação de checkpoint Merkle PQC em JSONL. |
| `global.env.govbrAuthorizeUrl` | `CAPIBA_GOVBR_AUTHORIZE_URL` | `https://sso.acesso.gov.br/authorize` | Endpoint OIDC do Gov.br (`sso.staging.acesso.gov.br` em homologação). |

Cabeçalhos aplicados por `crates/capiba-api/src/security.rs` em **todas as respostas**:
- `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`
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

### 6.1 Login Único Gov.br (OIDC)

O **login soberano por CPF único (Argon2id + HMAC)** permanece sempre ativo (`sovereign_cpf_always_enabled: true`). Para ativar também o Gov.br OIDC, preencha `CAPIBA_GOVBR_CLIENT_ID` e `CAPIBA_GOVBR_REDIRECT_URI` no Secret e valide sem expor segredos:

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
2. `cargo clippy --workspace --all-targets -- -D warnings`;
3. `cargo test --workspace`;
4. `node --check` em `web/app.js`, `web/sw.js`, `web/offline-queue.js` e `web/js/*.js`;
5. `bash -n deploy/entrypoint.sh deploy/k3s/integration-test.sh`;
6. `helm dependency build deploy/helm/capiba`, `helm lint` e `helm template` (produção + `values-k3s.yaml`) com validação YAML de todos os manifestos renderizados.
