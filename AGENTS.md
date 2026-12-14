# AGENTS.md — Guia Operacional para Agentes de Engenharia no Capiba

Este arquivo orienta agentes e contribuidores que trabalham no **Capiba** — infraestrutura pública não-estatal de inteligência territorial, observabilidade anti-sombra e controle social antifraude cobrindo **todos os 5.571 municípios e 27 Unidades Federativas do Brasil**, escrita em **Rust + PWA zero-build + WebAssembly**.

> **Documentação canônica do projeto:**
> - Visão geral e tour: [README.md](README.md) | Índice: [docs/README.md](docs/README.md)
> - Arquitetura dos 8 crates, Matriz 3D/RACI, Algedonia e 4D: [docs/arquitetura.md](docs/arquitetura.md)
> - ADR Lakehouse Estocológico & OLTP poliglota: [docs/arquitetura-lakehouse-estocologico.md](docs/arquitetura-lakehouse-estocologico.md)
> - Fontes oficiais (6 Eixos A–F): [docs/matriz-dados-nacionais.md](docs/matriz-dados-nacionais.md)
> - Referência de API REST & CLI do ETL: [docs/referencia-api-e-cli.md](docs/referencia-api-e-cli.md)
> - Operação, hardening e deploy (VPS, OpenTofu, Helm/k3s, Postgres 16+): [docs/operacao-e-deploy.md](docs/operacao-e-deploy.md)
> - Constituição e modelo econômico: [docs/constituicao-e-modelo-de-negocio.md](docs/constituicao-e-modelo-de-negocio.md)
> - Validação participativa Onda 2: [docs/validacao-participativa-onda2.md](docs/validacao-participativa-onda2.md)
> - Frontend PWA zero-build: [web/README.md](web/README.md)

---

## 1. Toolchain, Workspace e Mapa dos 8 Crates

- **Rust edition:** `2024` (workspace em [Cargo.toml](Cargo.toml)).
- **Toolchain fixada:** [rust-toolchain.toml](rust-toolchain.toml) (`1.100.1`, componentes `clippy`, `rustfmt`, target `wasm32-unknown-unknown`).
- **Lints globais (`[workspace.lints]`):** `unsafe_code = "forbid"` e `clippy::all = "warn"` (executado no CI com `-D warnings`).

| Crate | Licença | Papel Arquitetural | Módulos-chave & Features |
| :--- | :--- | :--- | :--- |
| **`crates/capiba-stoch`** | `MIT OR Apache-2.0` | Núcleo estocológico formal `#![no_std]` + `alloc` | Zero deps externas; `#![deny(missing_docs)]`, `#![deny(clippy::float_arithmetic)]`, `#![forbid(clippy::cast_possible_truncation)]`; ponto fixo `SCALE = 1_000_000`, `CoddValue`, `Bitemporal`, `LPA2v`, `FdeState`, CRDTs (`crdt/`), `Level1Cue` (`disclosure.rs`). |
| **`crates/capiba-core`** | `MIT OR Apache-2.0` | Base de Confiança Cívica (Pure-TCB `#![no_std]` + `alloc`) | Depende apenas de `capiba-stoch`; `#![deny(clippy::float_arithmetic)]`; `RawCpf`/`RawDeviceCoords` opacos (`cpf.rs`, `geo.rs`), `SanitizedSummary` (`privacy.rs`), `policy_params.rs`, `regional.rs` (`MetricAggregationSpec`, `EMANCIPATION_YEAR_BY_IBGE`, `DiD` em `i128`), `capital.rs` (`FiscalEdgeKind`, Súmula 227, `TCM`/`TCE`), `reputation.rs`, `participatory.rs` (Onda 2), `sha256.rs`, `ledger.rs`. |
| **`crates/capiba-wasm`** | `MIT OR Apache-2.0` | Fronteira WASM linear `#![no_std]` | 7 exports: `step`, `accept`, `diagnose`, `vectors_hash`, `abi_version`, `capiba_sha256`, `capiba_verify_merkle_root`. Única exceção auditada de ponteiros crus em `crates/capiba-wasm/src/abi.rs` (verificada por `tests/port.rs`). |
| **`crates/capiba-store`** | `AGPL-3.0-only` | Persistência OLTP, Cofre LGPD e PQC | Traits `CivicOltpStore` e `IdentityVaultStore`; backends `sqlite` (WAL, default) e `postgres` (PostgreSQL 16+); PQC híbrido multi-época (`pqc.rs`: `ed25519+ml-dsa-65`); `migrations.rs`; `policy_config.rs`; repositórios em `algedonia_repo/`, `auth_repo/`, `capital_repo/`, `reputation_repo/`, `regional_repo.rs`, `safe_channel_repo.rs`, `vault_repo.rs`, `ledger_repo.rs`, etc. |
| **`crates/capiba-lakehouse`** | `AGPL-3.0-only` | Lakehouse Público Estocológico (Zero-PII) | 5 camadas: Bronze CAS (`bronze.rs`, `s3_bronze.rs`), Prata/Ouro Arrow/Parquet zero-float (`iceberg/`, `iceberg_parquet.rs`, `gold_regional_rollups`, ponte estática `IBGE 1989 -> 2017`), Geo/PMTiles (`geo.rs`, `contextual_layers.rs`), Grafo CSR epistêmico (`graph/`), Vetorial Híbrido (`vector.rs`) e `diagnostics.rs`. Features: `default = ["local-fs", "geo", "graph", "vector", "sqlite"]`; opcionais: `postgres`, `iceberg-arrow`, `s3-object-store`, `mvt-pmtiles`. |
| **`crates/capiba-etl`** | `AGPL-3.0-only` | Pipeline Nacional (`--brasil`) & Conectores | 6 Eixos (A–F): `cli/` (`args.rs` com 77 ações leaf), `common/`, `connectors/`, `national/`, `lakehouse_sync.rs`, `corpus_bundle.rs`, `maintenance.rs`, `offline_fixture/`. Features: `sqlite` (default), `postgres`, `s3-object-store`. |
| **`crates/capiba-federation`** | `AGPL-3.0-only` | Federação, Custódia `L24` e Quórum FROST | `HyParView` 2PC (`hyparview.rs`), FROST `12-de-20` + cotas geopolíticas/anti-Sybil (`frost.rs`, `quotas.rs`), Shamir `2-de-3`/`3-de-4` (`shamir.rs`), `ML-DSA-65`, custódia em `redb` (`custody/`), watchdog solar (`solar.rs`), `ForkLocalLineage`. |
| **`crates/capiba-api`** | `AGPL-3.0-only` | Servidor HTTP Axum 0.8 & PWA Zero-Build | `routes/` (16 grupos de rotas + `privacy.rs`), `harness/` (IA estocológico + `llm.rs`), `security.rs`, `mtls.rs`, `scheduler.rs`, `sql_custody.rs`, `federation_client.rs`, `sync.rs`, `govbr.rs`, `email.rs`. Testes: 21 suítes (`20` em `tests/integration/main.rs` + `tests/postgres_infra_e2e.rs`). Features: `sqlite` (default), `postgres`, `s3-object-store`. |

### Diretórios e Arquivos Auxiliares Importantes

- `config/capiba.toml`: configuração não-secreta centralizada (precedência: env vars → `*_FILE` → `.env` → `config/capiba.toml`).
- `config/policy-params.toml`: parâmetros analíticos e limiares de domínio versionados (`schema_version = 1`, `policy_epoch >= 1`).
- `sql/`: schemas `schema.sql` e `schema_postgres.sql` (54 tabelas cívicas; 23 triggers SQLite / 21 triggers Postgres), mais `identity_schema.sql` e `identity_schema_postgres.sql` (9 tabelas de identidade).
- `web/`: PWA zero-build (`index.html`, `pass-broker.html`, `app.js`, `offline-queue.js`, `sw.js`, `css/`, `js/` com 34 módulos ES incluindo `fauna.js`, `assets/hero/`, `wasm/capiba_wasm.wasm`).
- `scripts/`: `check_pwa_and_contracts.mjs` (ESM, IDs DOM, contratos API, 57 vetores WASM) e `check_doc_drift.py` (regras `D1`–`D11`).
- `tests/pwa-e2e/`: suíte Playwright + `@axe-core/playwright` (`WCAG 2A/2AA`, CSP, jornadas por teclado).
- `deploy/`: `Caddyfile*`, `entrypoint.sh`, `litestream*.yml`, `worm-backup.yml`, `helm/capiba/`, `k3s/integration-test.sh`, `tofu/magalu-cloud/`, `vps-br/`, `scripts/smoke-e2e.sh`.
- `data/`: artefatos locais de runtime (`capiba_brasil.db`, `capiba_identity.db`, `capiba_custody.redb`, caches, `lakehouse/`, `merkle_anchors.jsonl`) — gitignored em `data/*`.

---

## 2. Invariantes Inegociáveis (Regras de Ouro)

Qualquer alteração deve preservar integralmente os contratos abaixo:

### 2.1 Pure-TCB, `#![no_std]` e Zero-Float
- Nunca introduza `f32`/`f64`, `unsafe` ou dependências de terceiros em `capiba-stoch`, `capiba-core` ou `capiba-wasm`.
- Os três crates devem compilar limpos para `wasm32-unknown-unknown`.
- Toda matemática crítica usa ponto fixo inteiro (`SCALE = 1_000_000`, `i64`/`i128` quando aplicável, ex. `DiD` estratificado em `i128`).

### 2.2 Privacidade, LGPD e Guardrail ECA
- `RawCpf` e `RawDeviceCoords` são tipos opacos sem `Debug`, `Display` ou `Clone` (garantidos por doctests `compile_fail` em `crates/capiba-core/src/lib.rs`). Nunca exponha CPF ou coordenadas brutas em logs, DTOs ou erros.
- Todo texto de sinal deve passar por `sanitize_signal_text` (`SanitizedSummary`), bloqueando dados individuais de menores e redirecionando para **Disque 100 / 190** enquanto preserva demandas coletivas sem PII.
- **Segregação física obrigatória:** dados cívicos ficam no banco cívico (54 tabelas, zero PII); identidade/credenciais ficam exclusivamente no `IdentityVaultStore` (9 tabelas isoladas). O `capiba-lakehouse` é estritamente **Zero-PII**.
- **Supressão small-cell e quórum dual:** use sempre o helper único em `crates/capiba-api/src/routes/privacy.rs` (`< 5 mil hab` / `k < 5`) e respeite o quórum dual anti-sabotagem (**Súmula 227 STJ**: `K >= 5`, `>= 48h`, `+ >= 2` locais para contínuos) com supressão HTTP pré-quórum para `public_contract` / `concession_operator`.

### 2.3 Política Zero Dado Sintético em Produção
- Nunca invente, preencha com médias fictícias ou interpole dados oficiais ausentes.
- Use explicitamente os status de proveniência (`ingested`, `entity_omission_verified`, `connector_pending`, `source_unavailable`) e a semântica de 4 estados de Codd (`Known`, `ApplicableUnknown`, `Inapplicable`, `NotAskable`).
- O modo `--offline` (`crates/capiba-etl/src/offline_fixture/`) é exclusivo para desenvolvimento e testes automatizados.

### 2.4 Parâmetros Versionados vs. Cláusulas Pétreas e Segredos
- Limiares analíticos configuráveis vivem em [config/policy-params.toml](config/policy-params.toml), com validação *fail-closed* em `crates/capiba-core/src/policy_params.rs` e carga em `crates/capiba-store/src/policy_config.rs` (`schema_version = 1`, `policy_epoch >= 1`; chaves desconhecidas ou limiares invertidos falham no startup).
- **Invariantes constitucionais são imutáveis em código** e **nunca** podem ser afrouxadas por configuração:
  - Cláusula Pétrea I: `STEWARDSHIP_MAX_SINGLE_FUNDER_PPM = 50_000` (teto de `5,0%` por financiador, trava ativa no `audit_ledger`).
  - Pisos LGPD / k-anonimato: `intersectional_min_population >= 5_000`, `intersectional_min_events >= 5`, `default_min_quorum >= 3`.
  - Quórum federado `FROST 12-de-20` (4 assentos/macrorregião, `>= 60%` interior, anti-Sybil) e janelas constitucionais em `capiba-federation`.
- Nunca armazene segredos, peppers ou seeds em `config/capiba.toml`, nem leia, edite ou comite `.env`.
- `helm template capiba deploy/helm/capiba` sem `global.secrets.existingSecret` (ou segredos fortes) deve continuar falhando fechado.

### 2.5 Paridade SQLite ↔ PostgreSQL 16+ e Build PG-Only
- Toda alteração de schema deve manter paridade exata entre:
  - `sql/schema.sql` e `sql/schema_postgres.sql` (mesma contagem de tabelas cívicas: 54; triggers equivalentes: 23 SQLite / 21 Postgres);
  - `sql/identity_schema.sql` e `sql/identity_schema_postgres.sql` (9 tabelas);
  - `crates/capiba-store/src/migrations.rs`.
- O build `--no-default-features --features postgres` nos crates `capiba-store`, `capiba-lakehouse`, `capiba-etl` e `capiba-api` deve compilar limpo e **não** puxar `rusqlite` ou `libsqlite3` na árvore de dependências (`cargo tree`).
- Em perfis HA (`deploy/helm/capiba/values-k3s-postgres-ha.yaml`), preserve a paridade de `CustodyKvBackend` (`redb` e `postgres`), nonces FROST (`frost_consumed_nonces`, `frost_pending_nonces`) e âncoras Merkle (`merkle_anchors_log`).

### 2.6 Rigor Estatístico, Territorial e Epistêmico
- Mantenha isolamento estrito **Plano A × Plano B** (`parent_id = NULL` nos nós analíticos) e agregação tipada (`MetricAggregationSpec` rejeitando métricas ordinais ou desconhecidas).
- Mantenha a ponte estática **`IBGE 1989 -> 2017`** restrita ao Lakehouse (nunca no OLTP), marcando períodos pré-emancipação com `NotAskable` via `EMANCIPATION_YEAR_BY_IBGE`.
- Em `crates/capiba-lakehouse/src/contextual_layers.rs`, preserve `area_proration_prohibited = true` (contagem exata ponto-em-polígono de equipamentos reais; nunca ratear por área).
- Preserve a separação epistêmica do rastro fiscal (`FiscalEdgeKind`: `DeterministicKey` vs `StructuralAffiliation`, `FungiblePool`, `OpaqueGap`) e do `contextual_evidence_pack` estritamente não-causal.

### 2.7 PWA Zero-Build, CSP e Reprodutibilidade WASM
- `web/` usa apenas **ES Modules nativos**, sem bundler ou transpilador.
- `web/sw.js` (`CACHE_NAME = "capiba-shell-v73"`) **deve** permanecer um script clássico (sem `import`/`export`), manter bypass `cache: "no-store"` para `/api/safe-channel/*` e respostas `no-store`/`private`, e nunca cachear mutações `/api/`.
- Respeite a CSP estrita (`script-src 'self' 'wasm-unsafe-eval'`), WCAG 2A/2AA e **Linguagem Simples** ativa por padrão (`plainGuide: true`, Lei nº 15.263/2025).
- **Reprodutibilidade WASM:** qualquer alteração em `capiba-stoch`, `capiba-core` ou `capiba-wasm` exige recompilar e atualizar `web/wasm/capiba_wasm.wasm` — o job `wasm-repro` do CI exige SHA-256 idêntico ao gerado por `cargo build -p capiba-wasm --target wasm32-unknown-unknown --release`.

### 2.8 Sincronia Doc × Code (`D1`–`D11`) e Helm
- O script [scripts/check_doc_drift.py](scripts/check_doc_drift.py) bloqueia divergências entre código e documentação canônica: contagem de módulos em `web/js/*.js`, `CACHE_NAME` em `web/sw.js`, triggers/ambientes de workflows, contagem de tabelas SQL, contagem de suítes em `crates/capiba-api/tests/`, rotas críticas e contagem de ações leaf em `crates/capiba-etl/src/cli/args.rs`, ausência de nomes legados pré-refatoração e metadados em `web/assets/hero/README.md` / `deploy/helm/capiba/Chart.yaml`. Atualize os docs afetados no mesmo commit sempre que alterar qualquer desses itens.
- Ao alterar subcharts em `deploy/helm/capiba/charts/`, execute `helm dependency build deploy/helm/capiba` e valide os perfis com `helm lint` e `helm template`.

---

## 3. Comandos de Verificação (Espelho do CI)

Referência autoritativa: [.github/workflows/ci.yml](.github/workflows/ci.yml).

```bash
# 1. Alvo WASM (#![no_std])
cargo check -p capiba-stoch -p capiba-core -p capiba-wasm --target wasm32-unknown-unknown

# 2. Clippy estrito no workspace (default features = sqlite)
cargo clippy --workspace --all-targets -- -D warnings

# 3. Clippy + testes da feature s3-object-store
cargo clippy -p capiba-lakehouse -p capiba-etl -p capiba-api --features s3-object-store --all-targets -- -D warnings
cargo test -p capiba-lakehouse --features "iceberg-arrow,s3-object-store"

# 4. Clippy + zero-SQLite para PostgreSQL
cargo clippy -p capiba-store -p capiba-lakehouse -p capiba-etl -p capiba-api --features postgres --all-targets -- -D warnings
cargo clippy -p capiba-store -p capiba-lakehouse -p capiba-etl -p capiba-api --no-default-features --features postgres --all-targets -- -D warnings
cargo tree -p capiba-api --no-default-features --features postgres | grep -iE 'rusqlite|libsqlite3' && exit 1 || true

# 5. Suíte Rust completa (SQLite default)
cargo test --workspace

# 6. Build WASM release, testes e verificação de paridade SHA-256
cargo build -p capiba-wasm --target wasm32-unknown-unknown --release
cargo test -p capiba-wasm
sha256sum target/wasm32-unknown-unknown/release/capiba_wasm.wasm web/wasm/capiba_wasm.wasm

# 7. Contratos PWA (ESM, DOM IDs, API, 57 vetores WASM), Doc x Code Drift e E2E
node scripts/check_pwa_and_contracts.mjs
python3 scripts/check_doc_drift.py
node --check tests/pwa-e2e/playwright.config.mjs tests/pwa-e2e/specs/pwa-e2e.spec.mjs
npm --prefix tests/pwa-e2e test

# 8. Paridade PostgreSQL 16 (quando houver instância Postgres 16 disponível)
# Exige DBs `capiba` e `capiba_identity` + CAPIBA_REQUIRE_PG_TESTS=1
# CAPIBA_TEST_POSTGRES_URL=postgres://... CAPIBA_TEST_IDENTITY_POSTGRES_URL=postgres://...
cargo test -p capiba-store --features postgres
cargo test -p capiba-lakehouse --features postgres -- --test-threads=1
cargo test -p capiba-etl --features postgres -- --test-threads=1
cargo test -p capiba-api --features postgres --lib sql_custody -- --test-threads=1
cargo test -p capiba-api --features postgres --test postgres_infra_e2e -- --test-threads=1
cargo test -p capiba-api --no-default-features --features postgres --lib
cargo test -p capiba-api --no-default-features --features postgres --test postgres_infra_e2e -- --test-threads=1

# 9. Infraestrutura (Dockerfile, scripts shell e Helm)
docker build --check .
bash -n deploy/entrypoint.sh deploy/k3s/integration-test.sh deploy/vps-br/setup.sh deploy/vps-br/render-cloud-init.sh deploy/vps-br/swap-traffic.sh deploy/vps-br/gen-mtls-certs.sh tests/pwa-e2e/start-test-server.sh
helm lint deploy/helm/capiba --set global.secrets.existingSecret=capiba-ci-secrets
helm lint deploy/helm/capiba -f deploy/helm/capiba/values-k3s.yaml
helm lint deploy/helm/capiba -f deploy/helm/capiba/values-k3s-postgres-ha.yaml --set global.secrets.existingSecret=capiba-ci-secrets
```

---

## 4. Convenções de Código, Commits e Higiene

- **Idioma:** documentação, mensagens voltadas ao cidadão (em **Linguagem Simples**, conforme Lei nº 15.263/2025 e VOLP) e comentários de domínio em **português do Brasil**; identificadores de código (símbolos, rotas, variáveis) em **inglês**.
- **Commits:** seguir *Conventional Commits* (`feat(...)`, `fix(...)`, `perf(...)`, `docs(...)`, `chore(...)`).
- **Higiene do workspace:** nunca versionar ou incluir em commits artefatos locais/gerados (`.env`, `data/*`, `*.db*`, `*.redb`, `.loopx/`, `playwright-report/`, `test-results/`, `tests/pwa-e2e/node_modules/`).
- **Execução local rápida:**

```bash
cp .env.example .env
cargo run -p capiba-etl -- --offline   # ou --brasil para base nacional oficial
cargo run -p capiba-api                # http://127.0.0.1:8000
```
