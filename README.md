# Capiba

Plataforma cívica nacional de inteligência territorial, observabilidade 4D anti-sombra e algedonia antifraude — 100% implementada em **Rust** (workspace autocontido com núcleo `#![no_std]`/WASM, criptografia pós-quântica híbrida `ed25519+ml-dsa-65` e PWA zero-build mobile-first).

O Capiba cobre **todos os 5.571 municípios e 27 Unidades Federativas do Brasil**, operando sob a política de **Zero Dado Sintético em Produção**: cada dimensão só é pontuada com base em **fontes oficiais primárias verificáveis** (IBGE, SICONFI/Tesouro Nacional, CNES/DataSUS, PNCP, TSE, INEP, SUAS, QSA/Receita Federal), distinguindo explicitamente **Omissão Verificada do Ente** (alerta de opacidade) de **Conector Pendente no Capiba** (não auditado).

---

## Arquitetura de Segurança e Invariantes (Rust Workspace)

O repositório é organizado em 4 crates autocontidos (`#![forbid(unsafe_code)]` em todo o workspace, edition 2024):

1. **`crates/capiba-core`** — Núcleo TCB puro (`#![no_std]` + `alloc`, **zero dependências externas**, `#![deny(clippy::float_arithmetic)]`, compilável para `wasm32-unknown-unknown`):
   - **Tipos opacos por construção**: `RawCpf` e `RawDeviceCoords` não implementam `Debug`, `Display`, `Clone` nem `Serialize` (verificados por doctests `compile_fail`), impedindo vazamento acidental de CPF ou coordenadas GPS em logs, erros ou JSON.
   - **Geometria inteira nacional**: tabela cosseno inteira `0°..36°` cobrindo todo o Brasil (de Roraima ao Chuí) sem ponto flutuante.
   - **`SanitizedSummary`**: construtor privado — todo texto público passa pelo guardrail **ECA/LGPD** (`privacy::sanitize_signal_text`), bloqueando PII e redirecionando violações individuais contra menores para **Disque 100 / 190**.
   - **Aritmética 100% inteira (`SCALE = 1_000_000`)**: Piso de Leontief + **Observabilidade 4D Anti-Sombra** (`axis_verdicts`, `shadow_masking_risk`, `spread_ppm`, `rapid_degradation_alert` por derivada temporal Δ), **2 Índices Transparentes** (Responsividade Cívica + `compute_official_outcome_index` com penalidade explícita somente para `entity_omission_verified`), **Detector de Divergência Financeira × Campo** em centavos inteiros (`i64`) e **Sistema 3\*** (fila proativa de contratos de alto valor em silêncio).
   - **SHA-256 / HMAC-SHA256 / Hash-chain / Merkle Root** puros e auditáveis.

2. **`crates/capiba-store`** — Camada de persistência SQLite (`bundled`, modo WAL) sobre `sql/schema.sql` (28 tabelas) + Criptografia Cripto-Ágil Pós-Quântica:
   - **Senhas cidadãs com Argon2id** (`argon2`) + CPF único armazenado somente como `HMAC-SHA256` (`cpf_hash`) e máscara `***.***.***-XX`.
   - **Assinatura Híbrida Pós-Quântica (`ed25519+ml-dsa-65`)**: combina **Ed25519** (`ed25519-dalek`) + **NIST FIPS 204 ML-DSA-65** (`fips204`) em checkpoints Merkle e dossiês verificáveis (`GET /api/crypto/public-key`).
   - **Inclusão Habitacional & Mobilidade**: suporte com igual dignidade a `fixed_residence`, `unhoused_vulnerability` (sem exigência de CEP/rua, vínculo opcional a CRAS/Centro Pop) e `unhoused_nomadic_choice`; estadias temporárias (`1..=90` dias) e verificação/detecção de cidade por GPS **100% em memória** (zero gravação de latitude/longitude).
   - **Matriz 3D Universal de Competências + RACI + Anti-Captura**: 10 macrocampos LOA (Portaria MOG 42/1999) × 6 naturezas × 4 esferas × 4 estágios com isolamento territorial rigoroso (zero vazamento entre cidades), Top-3 parlamentares mais votados no território, inércia judicial (`reference_only`), triggers SQLite append-only em `audit_ledger` e anti-remoção em `signal_authority_targets`.
   - **Repositórios Modulares**: separação limpa entre Reputação 4D Cívica (`reputation_repo.rs`), Índice de Resultado & Transparência Oficial (`official_index.rs`) e inteligência comparativa nacional (`comparison_repo.rs`).
   - **Proveniência e Lacunas (`territory_data_provenance`)**: registra por território e por fonte oficial se o dado foi `ingested`, `entity_omission_verified`, `connector_pending` ou `source_unavailable` com hash `SHA-256` e ano de referência.
   - **Anti-Maquiagem**: resposta oficial move o sinal para `response_under_review` e só encerra mediante confirmação comunitária em campo (`resolved_confirmed`) ou contestação com escalonamento automático (`escalated` estágio +1).

3. **`crates/capiba-etl`** — Pipeline ETL Nacional Brasil (`--brasil`) + Conectores Oficiais Reais:
   - **Estrutura Modular**: organizado em `common/` (HTTP/TLS, hash SHA-256, CSV/ZIP streaming, pareamento de bairros, proveniência), `connectors/` (um conector isolado por fonte oficial: IBGE, SICONFI, PNCP, QSA, TransfereGov, CNES, SUAS, OSCs, INEP, SIPIA, Senado, Câmara, TSE, Outcomes e Canais Eixo F), `national/` (orquestrador `--brasil` e enriquecimento por município) e `offline_fixture/` (fixture determinística exclusivamente para testes sem rede).
   - **Política Zero Dado Sintético**: no modo nacional (padrão / `--brasil` e ativação sob demanda), ingere apenas dados oficiais primários — **IBGE Localidades**, **IBGE Malhas v3**, **IBGE Censo 2022 completo**, **Tesouro Nacional / SICONFI**, **Ministério da Saúde / CNES DataSUS**, **PNCP**, **Receita QSA**, **TransfereGov**, **INEP**, **SUAS**, **SIPIA**, **OSCs/IPEA**, **Senado/Câmara** e **TSE**.
   - Onde uma fonte ainda não possui conector batch/live ou onde o ente foi omisso, registra explicitamente o estado em `territory_data_provenance` em vez de fabricar números.
   - Mantém `offline_fixture/` desacoplado da produção, usado exclusivamente por testes unitários e E2E sem rede.

4. **`crates/capiba-api`** — Servidor HTTP Axum 0.8 Modular (Hardening, Agendador Interno & Graceful Shutdown):
   - **Arquitetura Modular**: `lib.rs` (composição do `Router`), `state.rs`, `error.rs`, `dto.rs`, `routes/*` (`health.rs`, `auth.rs`, `territories.rs`, `signals.rs`, `reputation.rs`, `capital.rs`, `ledger.rs`), `security.rs` e `scheduler.rs`.
   - Serve toda a REST API (`/api/...`), panorama nacional das 27 UFs (`/api/states/overview`), comparador entre municípios (`/api/municipalities/compare`), proveniência de dados (`/api/territories/{id}/provenance`), detecção automática de cidade pela localização na home (`POST /api/location/auto-city`), busca e ativação de qualquer município brasileiro (`/api/states`, `/api/municipalities`, `/api/municipalities/search`, `/api/municipalities/activate`), chave pública PQC (`/api/crypto/public-key`), âncoras públicas Merkle PQC (`/api/ledger/anchors`), malhas GeoJSON (`/api/territories/{id}/geojson`) e PWA zero-build mobile-first (`/`, em `web/`).
   - **Hardening HTTP (`security.rs`)**: CSP estrita (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, HSTS condicional (`CAPIBA_HSTS_ENABLED`) e rate-limiting deslizante em memória (`429` + `Retry-After`) com suporte opcional a `X-Forwarded-For` (`CAPIBA_TRUST_PROXY`).
   - **Agendador Interno & Shutdown Seguro (`scheduler.rs`)**: sincronização incremental opcional (`CAPIBA_ETL_CRON_HOURS`), âncora periódica Merkle PQC em JSONL (`CAPIBA_MERKLE_ANCHOR_HOURS`, `CAPIBA_MERKLE_ANCHOR_PATH`) e `PRAGMA wal_checkpoint(TRUNCATE)` no encerramento gracioso (`SIGINT`/`SIGTERM`).
   - Integração plugável com **Login Único Gov.br (OIDC)** (`GET /api/auth/govbr/config`, `CAPIBA_GOVBR_*`, zero exposição de segredos), mantendo sempre ativo o login soberano por CPF único.

---

## Matriz Nacional dos 6 Eixos de Avaliação

O contrato completo de fontes oficiais, schemas, regras de omissão verificada e fases de ingestão está detalhado em [docs/matriz-dados-nacionais.md](docs/matriz-dados-nacionais.md):

| Eixo | Escopo Oficial | Status |
| :--- | :--- | :--- |
| **A — Dinheiro Público** | LOA real (**SICONFI**), Contratos reais (**PNCP** em janelas ≤365d), Sócios (**Receita QSA** automática), **Emendas Parlamentares (TransfereGov/MGI)** | **Ativo** (`--sync-pncp` + `--sync-qsa` + SICONFI + TransfereGov + `/api/capital/{contracts,qsa-alerts,amendments}`) |
| **B — Rede Física** | Saúde (**CNES/DataSUS**), Escolas/Creches (**INEP**), Assistência (**Censo SUAS/MDS**), CTs (**SIPIA/MDHC**), **OSCs (IPEA)** | **Ativo** (CNES + `--sync-suas` + `--sync-inep` + `--sync-oscs` + `--sync-sipia`) |
| **C — Socioeconômico e Resultados** | **Censo 2022 completo** (renda/domicílios/idades/saneamento/alfabetização) + **IDEB 2023 (INEP)** + **Mortalidade Infantil 2022 (SIM)** + **PIB municipal/per capita (IBGE)** | **Ativo** (5.570 municípios com renda/PIB IBGE + `--sync-outcomes` / `--sync-outcomes-all`) |
| **D — Representação (3 Esferas)** | **Senado Federal** (81 Senadores) + **Câmara Leg. 57** + **TSE 3 Ciclos (`2022`, `2024`, `2026`)** com status temporal (`in_office`, `elected_transition_2027`, `ended`) | **Ativo** (`--sync-senado` + `--sync-tse` + `--import-tse-cand <csv>`) |
| **E — Geometria Oficial** | Cascata oficial: RPAs/Subprefeituras → **17.576 Bairros Censo 2022** → Distritos + Setores Censitários (zero grade sintética) | **Ativo** (Malhas IBGE + Distritos/Subdistritos + `--sync-bairros` + Mapa 27 UFs) |
| **F — Canais de Protocolo** | **Fala.BR/CGU**, **MPF/DPU/TCU/Disque 100**, curadoria auditada (`.gov.br`/`.leg.br`/`.mp.br`/`.jus.br`/`.def.br`/`.tc.br`) e **Ofício PQC** | **Ativo** (`POST /api/authorities/{id}/official-channels` + `GET /api/signals/{id}/dispatch-pack` + fluxos PWA) |

---

## Estrutura do Repositório

```text
capiba/
├── Cargo.toml                           # Workspace Rust (edition 2024, clippy estrito)
├── Dockerfile                           # Build multi-stage (capiba-api + capiba-etl + Litestream, não-root)
├── .github/workflows/ci.yml             # CI: wasm32, clippy -D warnings, cargo test, node --check, bash -n, Helm lint/template
├── deploy/                              # entrypoint.sh, litestream.yml, helm/capiba/ (Umbrella) e k3s/integration-test.sh
├── crates/
│   ├── capiba-core/                     # TCB puro #![no_std] + zero deps + wasm32 (2 índices 4D inteiros)
│   ├── capiba-store/src/                # SQLite WAL, Argon2id, Ed25519+ML-DSA-65
│   │   ├── reputation_repo.rs           # Reputação 4D Cívica (Piso de Leontief + Anti-Sombra)
│   │   ├── official_index.rs            # Índice de Resultado & Transparência Oficial
│   │   ├── comparison_repo.rs           # Comparador municipal + visão agregada das 27 UFs
│   │   └── {algedonia,auth,capital,geo,ledger,routing,territory}_repo.rs + pqc.rs + db.rs
│   ├── capiba-etl/src/                  # ETL Nacional Brasil modular (Zero Dado Sintético)
│   │   ├── common/                      # http.rs, hash.rs, csv.rs, bairro_match.rs, provenance.rs
│   │   ├── connectors/                  # ibge, siconfi, pncp, qsa, amendments, cnes, suas, oscs, inep, sipia, senado, camara, tse, outcomes, channels
│   │   ├── national/                    # orchestrator.rs (--brasil) + city_detail.rs
│   │   └── offline_fixture/             # Fixture determinística offline exclusivamente para testes
│   └── capiba-api/src/                  # Servidor Axum 0.8 modular + suíte E2E e auditoria de contrato PWA
│       ├── routes/                      # health, auth, territories, signals, reputation, capital, ledger
│       └── lib.rs, main.rs, state.rs, error.rs, dto.rs, security.rs, scheduler.rs
├── sql/
│   └── schema.sql                       # Schema universal (28 tabelas + triggers imutáveis/anti-captura)
├── web/                                 # PWA mobile-first zero-build (ES modules nativos, CSP estrita)
│   ├── js/                              # state, format, api, uf-theme, auth, map-br, territory, signals, capital, reputation, curation
│   └── index.html, styles.css, uf-themes.css (27 UFs), app.js, offline-queue.js (IndexedDB), sw.js (capiba-shell-v27)
├── data/                                # Banco nacional (capiba_brasil.db), malhas GeoJSON e merkle_anchors.jsonl
└── docs/                                # Documentação canônica (arquitetura, matriz nacional, operação/deploy)
```

---

## Como Executar (Base de Dados Nacional — 27 UFs e 5.571 Municípios)

Pré-requisito: Rust toolchain (`rustup`, testado em `rustc 1.100.1`).

```bash
# 1. Montar/atualizar a Base de Dados Nacional (Zero Dado Sintético — IBGE 5.571 cidades, todos os 319 municípios >= 100 mil hab. ativos por padrão, 17.576 bairros oficiais Censo 2022, 81 Senadores, SICONFI, CNES, TransfereGov e PNCP)
cargo run -p capiba-etl -- --brasil

# (Comandos modulares — APIs vivas e dumps streaming filtráveis por --uf <UF>)
cargo run -p capiba-etl -- --sync-pncp --uf PE             # Contratos PNCP reais (janelas <=365d) + QSA automático
cargo run -p capiba-etl -- --sync-tse --uf PE              # TSE 3 ciclos (2022/2024/2026) + Câmara Leg. 57
cargo run -p capiba-etl -- --sync-suas --uf PE             # CRAS, CREAS e Centro Pop (SAGI/MDS)
cargo run -p capiba-etl -- --sync-inep --uf PE             # Escolas e creches públicas (INEP Censo Escolar)
cargo run -p capiba-etl -- --sync-oscs --uf PE             # OSCs reais (Mapa das OSCs / IPEA)
cargo run -p capiba-etl -- --sync-sipia --uf PE            # Conselhos Tutelares (SIPIA / MDHC)
cargo run -p capiba-etl -- --sync-outcomes                 # IDEB 2023 + Mortalidade Infantil SIM + PIB per capita (cidades ativas)
cargo run -p capiba-etl -- --sync-outcomes-all             # IDEB 2023 + SIM + PIB/Renda IBGE para todos os 5.570 municípios
cargo run -p capiba-etl -- --sync-bairros                  # 17.576 bairros oficiais IBGE Censo 2022
cargo run -p capiba-etl -- --sync-senado                   # 81 Senadores reais + canais .senado.leg.br
cargo run -p capiba-etl -- --sync-qsa                      # QSA Receita Federal para CNPJs contratados
cargo run -p capiba-etl -- --import-tse-cand arquivo.csv   # Importa eleitos reais TSE 2024/2022/2026 (CSV oficial)
cargo run -p capiba-etl -- --import-inep arquivo.csv       # Importa escolas/creches públicas INEP (CSV oficial)

# (Opcional: ativar/auditar qualquer município do interior via CLI)
cargo run -p capiba-etl -- --db-path data/capiba_brasil.db --city Caruaru --uf PE
cargo run -p capiba-etl -- --db-path data/capiba_brasil.db --ibge 3543402

# (Opcional: gerar base piloto offline determinística exclusivamente para testes sem internet)
cargo run -p capiba-etl -- --offline

# 2. Subir o servidor Axum (abre automaticamente data/capiba_brasil.db se existir; http://127.0.0.1:8000)
cargo run -p capiba-api
```

Na home (`http://127.0.0.1:8000`), o PWA detecta automaticamente o município do usuário pela localização do dispositivo (`POST /api/location/auto-city`, **em memória e sem jamais armazenar GPS**), ou permite buscar e ativar qualquer um dos **5.571 municípios** pelo seletor de cidade no topo, exibindo a proveniência oficial de cada eixo (`GET /api/territories/{id}/provenance`).

### Variáveis de Ambiente (`capiba-api`)

- **Core / Servidor**: `CAPIBA_BIND` (padrão `127.0.0.1:8000`; `0.0.0.0:8000` em container), `CAPIBA_DB_PATH`, `CAPIBA_STATIC_DATA_DIR` (`data/static`), `CAPIBA_WEB_DIR` (`web`), `CAPIBA_SALT`, `CAPIBA_SIGNING_SEED`, `RUST_LOG` (`info`).
- **Hardening HTTP**: `CAPIBA_HSTS_ENABLED` (`false` padrão; `true` atrás de Ingress TLS), `CAPIBA_TRUST_PROXY` (`false` padrão; `true` atrás de Ingress/Traefik/NGINX para `X-Forwarded-For`), `CAPIBA_RATE_LIMIT_WRITE_PER_MIN` (`60`), `CAPIBA_RATE_LIMIT_READ_PER_MIN` (`600`; `0` desabilita).
- **Agendador Interno & Âncora Merkle PQC**: `CAPIBA_ETL_CRON_HOURS` (`0` = desabilitado), `CAPIBA_MERKLE_ANCHOR_HOURS` (`0` = desabilitado), `CAPIBA_MERKLE_ANCHOR_PATH` (`data/merkle_anchors.jsonl`).
- **Backup Contínuo (Litestream)**: `CAPIBA_LITESTREAM_REPLICA_URL` (`gcs://...` ou `s3://...`).
- **Gov.br OIDC (opcional)**: `CAPIBA_GOVBR_CLIENT_ID`, `CAPIBA_GOVBR_REDIRECT_URI`, `CAPIBA_GOVBR_AUTHORIZE_URL` (inspecionável em `GET /api/auth/govbr/config` sem expor segredos).

### Deploy em Kubernetes (Umbrella Helm Chart + k3s)

Consulte o guia completo em [docs/operacao-e-deploy.md](docs/operacao-e-deploy.md) para deploy via **Umbrella Helm Chart** ([deploy/helm/capiba/](docs/operacao-e-deploy.md)), replicação contínua SQLite WAL via Litestream, CronJobs periódicos de ETL/auditoria de ledger, validação de integração no **k3s** (`./deploy/k3s/integration-test.sh`) e auditoria externa das âncoras Merkle PQC (`GET /api/ledger/anchors`).

---

## Verificação e Testes

```bash
# Verificar compilação do núcleo TCB puro para WebAssembly (zero deps, zero float, zero unsafe)
cargo check -p capiba-core --target wasm32-unknown-unknown

# Auditoria estática estrita em todos os crates e alvos
cargo clippy --workspace --all-targets -- -D warnings

# Suíte completa: testes unitários, compile_fail doctests, PQC, triggers SQLite, ETL e E2E HTTP/PWA
cargo test --workspace

# Validação de sintaxe dos módulos ES nativos do PWA
for f in web/app.js web/sw.js web/offline-queue.js web/js/*.js; do node --check "$f"; done
```

---

## Governança, Modelo Econômico e Licença Híbrida

O Capiba opera como um **Comuns de Contrapoder Cívico** (*Civic Counterpower Commons*), formalizado em [docs/CONSTITUICAO_E_MODELO_DE_NEGOCIO.md](docs/CONSTITUICAO_E_MODELO_DE_NEGOCIO.md):

- **4 Cláusulas Pétreas**: zero receita/patrocínio/governança B2G ou de contratadas/concessionárias auditáveis; zero extração ou monetização de dados ou atenção da população; zero paywall para funcionalidades de contrapoder popular; e direito garantido de *fork* pacífico (`ForkLocalLineage`) com custódia arquivística contínua (`L24`).
- **Sustentabilidade & Separação de Poderes**: associação civil/instituto sem fins lucrativos + Fundo Patrimonial (Lei nº 13.800/2019), teto estatutário de `<= 5%` de receita por financiador, proibição de porta giratória, contabilidade 100% aberta no próprio `audit_ledger` e serviços **B2Counterpower** (nós federados/guardiões FROST/espelhos ETL, pacotes forenses reprodutíveis e formação em auditoria `S3*`). O mantenedor jurídico é separado da custódia criptográfica (`FROST t-of-n` rotativo) e do núcleo matemático puro selado.
- **Licença Híbrida**:
  - **`AGPL-3.0-only`** ([LICENSE-AGPL-3.0](LICENSE-AGPL-3.0)) em `crates/capiba-store/`, `crates/capiba-etl/`, `crates/capiba-api/` e `web/` — bloqueia o fechamento comercial em nuvem (*GovTech*) ou a remoção das travas anti-captura.
  - **`MIT OR Apache-2.0`** ([LICENSE-APACHE-2.0](LICENSE-APACHE-2.0) e [NOTICE](NOTICE)) em `crates/capiba-stoch/` e `crates/capiba-core/` — garante auditabilidade máxima e reuso livre do núcleo puro `#![no_std]` (incluindo atribuição explícita aos módulos internalizados do [stochology](https://github.com/0b3st4f3r4/stochology) em [NOTICE](NOTICE)).

---

## Documentação

- [Constituição e Modelo de Negócio (Comuns de Contrapoder Cívico)](docs/CONSTITUICAO_E_MODELO_DE_NEGOCIO.md)
- [Arquitetura do Sistema (Rust, Matriz 3D, Algedonia, Reputação 4D e PWA)](docs/arquitetura.md)
- [Matriz Nacional de Dados Oficiais (6 Eixos & Zero Dado Sintético)](docs/matriz-dados-nacionais.md)
- [Operação, Hardening e Deploy em Produção](docs/operacao-e-deploy.md)
