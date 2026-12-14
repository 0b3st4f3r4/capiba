# Capiba

**Inteligência territorial, observabilidade anti-sombra e controle social antifraude para todos os 5.571 municípios e 27 Unidades Federativas do Brasil — 100% em Rust.**

O **Capiba** nasceu para resolver quatro gargalos crônicos do controle social no Brasil: dados públicos espalhados em dezenas de portais desconectados, ouvidorias onde o órgão reclamado encerra a demanda sozinho sem confirmação da população, médias numéricas que escondem colapsos localizados (Lei de Goodhart) e o risco de captura política ou comercial da própria ferramenta.

Para responder a isso, o projeto combina **fontes oficiais primárias verificáveis** (IBGE, Tesouro Nacional/SICONFI, PNCP, Receita Federal/QSA, TransfereGov, CNES/DataSUS, INEP, SUAS, SIPIA, IPEA, MinC, Senado, Câmara e TSE), um **motor matemático determinístico em aritmética inteira** (`#![no_std]` e compilado em WebAssembly para verificação local no navegador), **segregação física de dados pessoais (LGPD)**, **assinatura híbrida pós-quântica (`ed25519+ml-dsa-65`)** e uma política estrita de **Zero Dado Sintético em Produção**: quando um ente público omite dados obrigatórios, o Capiba registra **Omissão Verificada (`entity_omission_verified`)**; quando um conector ainda está pendente, marca explicitamente como **Não Auditado (`connector_pending`)** sem jamais inventar números.

> **Novo no projeto?** Leia o **[Guia Ponta-a-Ponta para Humanos](docs/guia-ponta-a-ponta.md)** para entender cada tela, conceito e fluxo sem precisar ler código primeiro, ou navegue pelo **[Índice da Documentação](docs/README.md)**.

---

## Tour Visual (Aplicação Real em Execução)

<p align="center">
  <img src="docs/assets/tour-capiba.gif" alt="Tour ponta-a-ponta do Capiba sobre dados reais do Brasil" width="960" />
</p>

### Galeria de Telas Principais (Desktop & Mobile)

| Território & Enciclopédia Viva (`3 Superfícies`) | Diagnóstico 4D Anti-Goodhart (`Piso de Leontief`) |
| :---: | :---: |
| <img src="docs/assets/01-territorio-hero.png" alt="Tela Território com hero, ciclo solar e resumo territorial de Recife/PE" width="460" /> | <img src="docs/assets/03-diagnostico-4d.png" alt="Diagnóstico Territorial e de Entidades Não-Comparativo Anti-Goodhart" width="460" /> |
| **Dinheiro Público (`PNCP · LOA · QSA · Emendas`)** | **Brasil 27 UFs & Mobile-First (`390×844`)** |
| <img src="docs/assets/04-dinheiro-publico.png" alt="Rastreabilidade de contratos PNCP, alertas QSA e Sistema 3*" width="460" /> | <img src="docs/assets/10-mobile-territorio.png" alt="Versão mobile responsiva da aba Território com barra de navegação inferior" width="210" /> |

### Adaptação Automática às 27 UFs, Modo Escuro e PWA Mobile

<p align="center">
  <img src="docs/assets/temas-uf-e-mobile.gif" alt="Adaptação automática às bandeiras estaduais, modo escuro WCAG AA/AAA e layout mobile" width="900" />
</p>

---

## Como o Capiba Funciona Ponta-a-Ponta

1. **Coleta Oficial sem Dado Sintético (`capiba-etl`)** — O pipeline consulta APIs e dumps oficiais primários dos **6 Eixos (A–F)** e carimba cada lote com hash `SHA-256`, ano de referência e status de proveniência (`ingested`, `entity_omission_verified`, `connector_pending`, `source_unavailable`).
2. **Enciclopédia Viva, Malha Multiescala & Diagnóstico Anti-Goodhart (`capiba-stoch` + `capiba-core` + `capiba-store`)** — Cada território é lido sobre **3 Superfícies Não-Compensáveis** (**Vital** $S_{\text{vital}}$, **Epistêmica** $S_{\text{epi}}$ e **Governança** $S_{\text{gov}}$) com semântica de 4 estados de Codd (`Known`, `ApplicableUnknown`, `Inapplicable`, `NotAskable`) e **Piso de Leontief** (o pior eixo determina o regime, impedindo médias maquiadas). Opera sobre malhas oficiais multiescala (`data/static/ibge_regions_2017.json`: **5.571** municípios, **510** RGIs e **133** RGInts) e malhas transversais da **Fase 2** (`rm_ride`, `sus_cir`, `munic_consortia`, fluxos `territory_flows` `REGIC2018`/`SIH-OD` e camadas Classe (ii) `authority_jurisdiction_meshes` para Favelas, 34 DSEIs/TIs, Quilombos e RESEX) com isolamento estrito **Plano A × Plano B** (`parent_id = NULL` nos nós analíticos), agregação tipada (`MetricAggregationSpec` rejeitando métricas ordinais ou desconhecidas), mapa de emancipações (`EMANCIPATION_YEAR_BY_IBGE`), **Interseccionalidade & Desigualdade Intraurbana** (`intra_mun_sanitation_gap_ppm`, `favela_sanitation_gap_ppm`) e **DiD em 3 níveis** (`i128` estratificado por porte × RCL per capita). Inclui **Pooling Bayesiano Empírico**, banda adaptativa em $1/\sqrt{n_{\text{eff}}}$, separação epistêmica estrita do rastro fiscal (`FiscalEdgeKind`: `DeterministicKey` vs `StructuralAffiliation`, `FungiblePool` e `OpaqueGap` de Emendas Pix), `clientelism_risk_alert`, métricas de **Inércia Regulatória** + gate paralelo S1→S2/S3, Camada Cidadã em **Linguagem Simples (Lei nº 15.263/2025)** ativa por padrão (`plainGuide: true`, com alternância para Modo Auditoria) e comparação justa restrita a **grupos de pares** no Comparador em **Brasil 27 UFs**.
3. **Algedonia, Matriz 3D/RACI, Contratadas, Canal Seguro v2 e Cofre Temporal v2 (`capiba-store` + `capiba-api`)** — Sinais coletivos passam pelo guardrail **ECA/LGPD** contextual (bloqueio absoluto para dados individuais de menores e redirecionamento para **Disque 100 / 190**, preservando demandas coletivas estruturais sem PII), entram no `audit_ledger` append-only e são roteados pela **Matriz 3D** (10 macrocampos LOA × 6 naturezas × 4 esferas × 4 estágios, incluindo Top-3 parlamentares TSE pareados com `legislative_committee`, geografia votos × emendas + HHI, revisão orgânica multi-autor, guarda não punitiva em janela pré-eleitoral 90d, Mediação Coletiva Qualificada com **Conselhos Setoriais Paritários**, regra exata **`TCM` vs `TCE`** (`BA/GO/PA`, capitais `SP:3550308` e `RJ:3304557`), Single-Primary em concessionárias apontando **Reguladora + Poder Concedente + PROCON**, embargo protetivo `embargo_status` / `protective_embargo_until` e triggers anti-remoção). Sinais contra empresas contratadas/concessionárias (`public_contract` / `concession_operator`) obedecem a quórum dual anti-sabotagem (**Súmula 227 STJ**: `K >= 5` + `>= 48h` e `+ >= 2` locais para contínuos) e **supressão HTTP pré-quórum**, enquanto a supressão small-cell (`< 5 mil hab` / `k < 5`) atua via helper único e o `dispatch-pack` anexa `contextual_evidence_pack` estritamente não-causal. Respostas oficiais vão para `response_under_review`, contratos `>= R$ 500 mil` em silêncio entram no **Sistema 3\***, e testemunhas contam com **Cofre Temporal v2** (`capiba:vault:v2`) e **Canal Seguro v2** (`HKDF-SHA256` + AAD, padding discreto `128..4096 B`, *trial decryption*, `PBKDF2-SHA256 >= 200k` + Shamir `2-de-3` / `3-de-4`).
4. **Verificação Zero-Trust, Lakehouse Aberto, PQC Multi-Época e Federação (`capiba-wasm` + `capiba-lakehouse` + `capiba-federation`)** — O navegador verifica provas Merkle, hash-chain e kernels matemáticos localmente via `capiba_wasm.wasm` e oferece seletor de **Jornadas Cívicas** acessíveis por teclado; as chaves híbridas `ed25519+ml-dsa-65` suportam **rotação multi-época**; o Lakehouse materializa Bronze CAS (`LocalFs` / S3), Arrow/Parquet zero-float (incluindo **`gold_regional_rollups`** particionado em `mesh={mesh_id}/valid_year={year}/part.parquet`, ponte estática **`IBGE 1989 -> 2017`** sem `IBGE 1989` no OLTP com `NotAskable` pré-emancipação, e isolamento `territory_scope = 'consortium'`), PMTiles HTTP 206, **camadas vetoriais ponto-em-polígono** em `geo/contextual_layers/` (bacias, biomas, UCs, TIs e concessões contando exclusivamente equipamentos reais com `area_proration_prohibited = true`), grafo societário **CSR epistêmico** (com `cnpj_root_8`, trilha `Mandate -> CODEVASF/DNOCS/DNIT -> Contract` e `analyze_regional_overlap`) e busca vetorial híbrida com indexação sanitizada de gazetas do **`Querido Diário`** (`qd:` em `PublicDocuments` multi-região no `harness/` via `territory_closure` unimesh), allowlist positiva `ResponsesAndS3Star` e anti-álibi pareado; a **Validação Participativa Onda 2** ([docs/validacao-participativa-onda2.md](docs/validacao-participativa-onda2.md)) audita *Stop-the-Line* e fallback localizado em [regional-voice.js](web/js/regional-voice.js); e nós federados operam com `HyParView`, **cotas geopolíticas `FROST 12-de-20`** (`4` assentos/macrorregião, `>= 60%` interior, cotas por classe, anti-Sybil `24m`/`36m`, ancoragem `dkg_committee_root_sha256` + `committee_quota_sha256`), `ML-DSA-65`, watchdog solar e *fork* pacífico (`ForkLocalLineage`).

```mermaid
flowchart LR
    PUB["Fontes Oficiais Primárias<br/>IBGE · SICONFI · PNCP · QSA · TransfereGov<br/>CNES · INEP · SUAS · SIPIA · IPEA · MinC · TSE"]
    ETL["capiba-etl<br/>54/54 Conectores + Zero Dado Sintético"]
    OLTP["capiba-store (SQLite WAL / Postgres 16+)<br/>54 tabelas cívicas + 23 triggers (21 Postgres) + Ed25519+ML-DSA-65"]
    VAULT["Cofre LGPD Isolado<br/>capiba_identity.db (9 tabelas · Argon2id · HMAC-SHA256)"]
    LAKE["capiba-lakehouse<br/>Bronze CAS Local/S3 · Iceberg/Parquet · PMTiles · CSR SHA-256 · Vetorial"]
    FED["capiba-federation<br/>FROST t-of-n · HyParView · redb L24 · Watchdog Solar"]
    API["capiba-api (Axum 0.8)<br/>16 grupos de rotas (+ privacy.rs) · CSP/HSTS/mTLS · IA Harness"]
    PWA["PWA Zero-Build (web/)<br/>34 módulos ES · Fauna Cívica · 27 UFs · Offline DTN · capiba_wasm.wasm"]

    PUB --> ETL --> OLTP
    ETL --> LAKE
    OLTP <--> API
    VAULT <--> API
    LAKE --> OLTP
    LAKE --> API
    FED <--> API
    API <--> PWA
```

---

## Arquitetura do Workspace Rust (8 Crates)

Todo o workspace utiliza **Rust edition 2024** com `#![forbid(unsafe_code)]` (exceto a fronteira FFI isolada em `crates/capiba-wasm/src/abi.rs`, auditada por teste em tempo de execução):

| Crate | Papel Arquitetural | Características & Garantias Principais | Licença |
| :--- | :--- | :--- | :--- |
| **`crates/capiba-stoch`** | Núcleo matemático e estocológico puro | `#![no_std]` + `alloc`, **zero deps externas**, `#![deny(clippy::float_arithmetic)]`, ponto fixo `SCALE = 1_000_000`, `CoddValue`, `Bitemporal`, `LPA2v`, lógica paraconsistente (`FdeState`), CRDTs (`RehabLattice`, `StoreCarryQueue`) e `Level1Cue` (`<= 10 bits/s`). | `MIT OR Apache-2.0` |
| **`crates/capiba-core`** | Base de Confiança Cívica (Pure-TCB) | `#![no_std]` + `alloc`, compilável para `wasm32-unknown-unknown`. Tipos opacos `RawCpf` e `RawDeviceCoords` (doctests `compile_fail`), geometria inteira `0°..36°`, `SanitizedSummary` (ECA/LGPD), `FiscalEdgeKind` + inércia regulatória + `clientelism_risk_alert`, quórum dual Súmula 227 STJ + `TCM`/`TCE`, kernel regional zero-float (`regional.rs`: `MetricAggregationSpec`, `EMANCIPATION_YEAR_BY_IBGE`, `historical_ibge_codd_status`, interseccionalidade + `DiD` 3 níveis em `i128`), avaliador `participatory.rs` Onda 2, SHA-256 e Merkle. | `MIT OR Apache-2.0` |
| **`crates/capiba-wasm`** | Verificador Zero-Trust no navegador | Porta `#![no_std]` com 7 exports WASM (`step`, `accept`, `diagnose`, `vectors_hash`, `abi_version`, `capiba_sha256`, `capiba_verify_merkle_root`) consumidos por `web/js/wasm-verifier.js` sob CSP estrita (`'wasm-unsafe-eval'`). | `MIT OR Apache-2.0` |
| **`crates/capiba-store`** | Persistência OLTP, Cofre LGPD e PQC | Suporta **SQLite WAL** (padrão, zero deps externas) e **PostgreSQL 16+** (`--features postgres`) via traits `CivicOltpStore` e `IdentityVaultStore`. **54 tabelas** cívicas + **9 tabelas** isoladas de identidade + **23 triggers** imutáveis (21 no Postgres, migração `0004` com `fiscal_flow_edges`, `authority_jurisdiction_meshes`, `regulated_concessions`, `municipality_concessions`, `contract_target_territories` e `territory_flows`, além de `frost_consumed_nonces`, `frost_pending_nonces` e `merkle_anchors_log`), malhas DAG e transversais (`rm_ride`, `sus_cir`, `munic_consortia`), `DiD` zero-float em `i128`, canal seguro v2, pooling Bayesiano, Argon2id, Gov.br OIDC PKCE e `ed25519+ml-dsa-65`. | `AGPL-3.0-only` |
| **`crates/capiba-lakehouse`** | Lakehouse Público Estocológico (Zero-PII) | 5 camadas portáteis para *Fork Pacífico*: Bronze CAS (`LocalFs` / `--features s3-object-store`), Prata/Ouro Arrow/Parquet zero-float (`gold_regional_rollups` particionado + ponte estática `historical_ibge_1989_2017` sem `IBGE 1989` no OLTP), `PMTiles v3` (`HTTP 206`) + camadas vetoriais ponto-em-polígono `contextual_layers.rs` (`COUNT` exato, zero rateio por área), grafo `CSR` epistêmico (`FiscalEdgeKind` + `analyze_regional_overlap`) e busca vetorial híbrida multi-região (`VectorScopeFilter::{territory_ids, source_ref_prefix}` + `ResponsesAndS3Star`). | `AGPL-3.0-only` |
| **`crates/capiba-etl`** | Pipeline Nacional (`--brasil`) & Conectores | Conectores modulares por fonte oficial (`common/`, `connectors/`, `national/`, `lakehouse_sync.rs`, `corpus_bundle.rs`, `maintenance.rs`) com malhas `rm_ride`/`sus_cir`/`munic_consortia`, fluxos `territory_flows`, `fiscal_flow_edges`, camadas Classe (ii), pontos reais `contextual_point_layers.rs`, materialização `IBGE 1989 -> 2017`, gazetas `Querido Diário` (`qd:`) sanitizadas em `PublicDocuments`, snapshot `data/static/ibge_regions_2017.json` + `offline_fixture/`. | `AGPL-3.0-only` |
| **`crates/capiba-federation`** | Federação, Custódia `L24` e Quórum FROST | `HyParView` 2PC, DKG, cotas geopolíticas `FROST 12-de-20` + anti-Sybil (`quotas.rs`), Shamir `2-de-3`/`3-de-4` com separação física (`shamir.rs`), co-assinatura `ML-DSA-65`, custódia em `redb`, `AllostaticCareLedger`, watchdog solar e manifesto `ForkLocalLineage`. | `AGPL-3.0-only` |
| **`crates/capiba-api`** | Servidor HTTP Axum 0.8 & PWA Zero-Build | 16 grupos de rotas (`/api/*`, `/livez`, `/readyz`, incluindo `regions.rs` read-only e `safe_channel.rs` v2) + `privacy.rs` (supressão small-cell unificada), hardening (`security.rs`), mTLS (`mtls.rs`), agendador interno (`scheduler.rs`), sincronização S2/FROST (`federation_client.rs`, `sync.rs`), Assistente IA multi-provedor sob `Harness` estocológico (`llm.rs`, `harness/`) e serving do PWA (`web/`). | `AGPL-3.0-only` |

---

## Matriz Nacional dos 6 Eixos de Avaliação

O contrato completo de fontes oficiais, schemas, regras de omissão verificada e fases de ingestão está em [docs/matriz-dados-nacionais.md](docs/matriz-dados-nacionais.md):

| Eixo | Escopo Oficial | Principais Conectores & Rotas |
| :--- | :--- | :--- |
| **A — Dinheiro Público** | LOA real (**SICONFI**), Contratos reais (**PNCP** em janelas `<= 365d`), Sócios (**Receita QSA** automática), **Emendas Parlamentares (TransfereGov/MGI)** | `--sync-pncp`, `--sync-qsa`, `/api/capital/{contracts,loa,qsa-alerts,amendments,equivocations}` |
| **B — Rede Física** | Saúde (**CNES/DataSUS**), Escolas/Creches (**INEP**), Assistência (**Censo SUAS/MDS**), CTs (**SIPIA/MDHC**), **OSCs (IPEA)**, **Espaços Culturais (MinC/Mapas Culturais)** | `--sync-suas`, `--sync-inep`, `--sync-oscs`, `--sync-sipia`, `--sync-mapas-culturais`, `/api/facilities`, `/api/community-orgs` |
| **C — Socioeconômico e Resultados** | **Censo 2022 completo** (população, idades, renda, saneamento, alfabetização) + **IDEB 2023 (INEP)** + **Mortalidade Infantil 2022 (SIM)** + **PIB municipal/per capita (IBGE)** | `--sync-outcomes`, `--sync-outcomes-all`, `/api/territories/{id}/dossier`, `/api/territories/{id}/wiki` |
| **D — Representação (3 Esferas)** | **Senado Federal** (81 Senadores) + **Câmara Leg. 57** + **TSE 3 Ciclos (`2022`, `2024`, `2026`)** com status temporal (`in_office`, `elected_transition_2027`, `ended`) | `--sync-senado`, `--sync-tse`, `--import-tse-cand`, `sync-tse-dump` |
| **E — Geometria Oficial** | Cascata oficial: RPAs/Subprefeituras → **Bairros oficiais IBGE Censo 2022** → Distritos, Subdistritos e Setores Censitários Urbano/Rural (zero grade sintética) + `PMTiles` | `--sync-bairros`, `--sync-bairros-geojson`, `--sync-setores-rurais`, `/api/territories/{id}/geojson`, `/api/tiles/br.pmtiles` |
| **F — Canais de Protocolo** | **Fala.BR/CGU**, **MPF/DPU/TCU/Disque 100**, curadoria auditada (`.gov.br`/`.leg.br`/`.mp.br`/`.jus.br`/`.def.br`/`.tc.br`), **Ofício PQC** e **Cofre Temporal** | `POST /api/authorities/{id}/official-channels`, `GET /api/signals/{id}/dispatch-pack`, `/api/vault/{seal,verify}` |

---

## Estrutura do Repositório

```text
capiba/
├── Cargo.toml                           # Workspace Rust (8 crates, edition 2024, unsafe_code = forbid)
├── Dockerfile                           # Build multi-stage (capiba-api + capiba-etl + Litestream, não-root)
├── docker-compose.yml                   # Stack nacional: capiba-api + Caddy TLS/mTLS + perfil capiba-etl
├── .env.example                         # Modelo completo de variáveis (servidor, PQC, OIDC, SMTP, S3, federação, IA)
├── .github/workflows/                   # ci.yml (Rust/WASM/PWA, Postgres 16 parity, Playwright A11y, WASM repro, Lean 4, GHCR OCI, release-gate), pages.yml, infra-tofu.yml
├── config/capiba.toml                   # Configuração estruturada centralizada (sobrescrita apenas por CLI/env)
├── scripts/                             # check_pwa_and_contracts.mjs (ESM/DTO/DOM/WASM) + check_doc_drift.py (D1–D11)
├── tests/pwa-e2e/                       # Suíte Playwright + @axe-core/playwright (WCAG 2A/2AA, CSP e jornadas por teclado)
├── crates/
│   ├── capiba-stoch/                    # Núcleo formal #![no_std] (core/, math/, crdt/, disclosure.rs)
│   ├── capiba-core/                     # Pure-TCB #![no_std]/WASM (cpf, geo, privacy, algedonia, reputation, capital, civic_stoch, sha256, ledger)
│   ├── capiba-wasm/                     # Fronteira linear WASM ABI v1 (7 exports verificados)
│   ├── capiba-store/                    # OLTP SQLite/Postgres, Cofre LGPD, PQC Ed25519+ML-DSA-65 e repositórios
│   ├── capiba-lakehouse/                # Bronze CAS, Iceberg/Parquet zero-float, Geo/PMTiles, Grafo CSR, Vetorial Híbrido
│   ├── capiba-etl/                      # ETL Nacional Brasil (common/, connectors/, national/, lakehouse_sync, corpus_bundle, maintenance, offline_fixture)
│   ├── capiba-federation/               # FROST t-of-n, HyParView 2PC, redb bitemporal, solar watchdog, ForkLocalLineage
│   └── capiba-api/                      # Servidor Axum 0.8 (routes/*, security, mtls, scheduler, federation_client, sync, harness/, llm) + 21 suítes de testes (`20` em integration/main.rs + postgres_infra_e2e)
├── sql/
│   ├── schema.sql                       # Schema cívico SQLite (54 tabelas + 23 triggers imutáveis/anti-captura/anti-ciclo)
│   ├── identity_schema.sql              # Cofre LGPD SQLite isolado (9 tabelas)
│   ├── schema_postgres.sql              # Paridade PostgreSQL 16+ (54 tabelas + 21 triggers)
│   └── identity_schema_postgres.sql     # Paridade PostgreSQL 16+ (cofre LGPD)
├── web/                                 # PWA mobile-first zero-build (ES Modules nativos + WASM + CSP estrita)
│   ├── css/                             # 01-tokens.css .. 05-a11y-utilities.css + uf-themes.css (27 UFs)
│   ├── js/                              # 34 módulos ES (state, api, territory, city-wiki, regional-voice, glossary, fauna, methodology, reputation, signals, capital, curation, vault, federation, wasm-verifier, omnibox, ...)
│   ├── assets/hero/                     # Banco curado WebP das capitais e paisagens exclusivas por município/bioma (manifest.json)
│   ├── wasm/capiba_wasm.wasm            # Binário WASM compilado do verificador cliente
│   └── index.html, app.js, runtime-config.json, offline-queue.js, sw.js (capiba-shell-v73)
├── deploy/                              # Caddyfiles (padrão/canary/mTLS), entrypoint.sh, litestream*.yml, helm/capiba/ (RollingUpdate/PDB/ServiceMonitor/HPA), k3s/, tofu/magalu-cloud/, vps-br/
├── formal/lean/                         # Provas formais Lean 4 (CapibaSpec: 11 módulos + CheckAxioms.lean)
├── data/                                # Banco nacional local (capiba_brasil.db), malhas GeoJSON, merkle_anchors.jsonl (gitignored)
└── docs/                                # Documentação canônica e capturas reais (docs/assets/)
```

---

## Como Executar Localmente (Em Minutos)

Pré-requisitos: **Rust toolchain** (`rustup`, com target `wasm32-unknown-unknown` se for recompilar o WASM) e **Node.js** apenas se quiser validar a sintaxe JS do PWA.

### 1. Configurar o ambiente

```bash
cp .env.example .env
```

> Em bind local padrão (`127.0.0.1:8000`), os segredos de desenvolvimento funcionam fora da caixa. Para expor fora de `localhost` ou em produção, substitua `CAPIBA_SALT`, `CAPIBA_IDENTITY_PEPPER` e `CAPIBA_SIGNING_SEED` por segredos aleatórios (`openssl rand -hex 32`).

### 2. Popular o banco de dados

**Opção A — Base Nacional Oficial (recomendado, Política Zero Dado Sintético):**

```bash
# Monta o catálogo de 5.571 municípios (319 cidades >= 100 mil hab. ativas por padrão) + fontes oficiais
cargo run -p capiba-etl -- --brasil

# Opcional: sincronizar camadas específicas ou materializar o Lakehouse (Parquet + PMTiles + CSR + Vetorial)
cargo run -p capiba-etl -- --sync-pncp --uf PE
cargo run -p capiba-etl -- --sync-outcomes-all
cargo run -p capiba-etl -- --sync-lakehouse
```

**Opção B — Base Piloto Offline (rápida e sem internet, exclusivamente para testes locais):**

```bash
cargo run -p capiba-etl -- --offline
```

### 3. Subir o servidor e abrir o PWA

```bash
cargo run -p capiba-api
```

Abra **`http://127.0.0.1:8000`** no navegador. O sistema abre automaticamente `data/capiba_brasil.db` (se existir) e `data/capiba_identity.db`, servindo a API REST e o PWA zero-build na mesma origem.

> Para a lista completa de comandos e flags do `capiba-etl` e de todos os endpoints REST, consulte **[docs/referencia-api-e-cli.md](docs/referencia-api-e-cli.md)**.

---

## Verificação e Testes

```bash
# 1. Verificar compilação do núcleo Pure-TCB e do verificador WASM para wasm32-unknown-unknown
cargo check -p capiba-core --target wasm32-unknown-unknown
cargo check -p capiba-wasm --target wasm32-unknown-unknown

# 2. Auditoria estática estrita em todos os 8 crates e alvos
cargo clippy --workspace --all-targets -- -D warnings

# 3. Suíte completa: matemática inteira, compile_fail doctests, PQC multi-época, triggers SQLite, Lakehouse, Federação FROST/Fork e E2E HTTP/PWA
cargo test --workspace
cargo test -p capiba-lakehouse --features "iceberg-arrow,s3-object-store"

# 4. Contratos PWA (ESM, DOM IDs, 79 endpoints, 57/57 vetores WASM), Doc×Code Drift (D1–D11) e E2E/WCAG Playwright
node scripts/check_pwa_and_contracts.mjs
python3 scripts/check_doc_drift.py
npm --prefix tests/pwa-e2e test
```

---

## Deploy em Produção

O Capiba oferece quatro caminhos documentados em **[docs/operacao-e-deploy.md](docs/operacao-e-deploy.md)**:

1. **VPS 100% Brasileira + Docker Compose + Caddy + Litestream S3 Nacional** (`./deploy/vps-br/setup.sh --domain capiba.org`) — same-origin com TLS automático, backup contínuo de ambos os bancos SQLite WAL e suporte a Canary/Blue-Green (`swap-traffic.sh`) e federação mTLS (`gen-mtls-certs.sh`).
2. **Automação Declarativa OpenTofu (Magalu Cloud)** — módulos em `deploy/tofu/magalu-cloud/` + workflow `.github/workflows/infra-tofu.yml` com ambientes `dev`, `uat`, `pre-prod`, `prod`, `replica-ne` e `guardian` (todos `enabled = false` por padrão).
3. **Kubernetes (Umbrella Helm Chart + k3s)** — `deploy/helm/capiba/` com subcharts `capiba-api`, `capiba-etl`, `capiba-backup`, `RollingUpdate`/`PDB`, `ServiceMonitor`/`HPA`, `cert-manager`, Litestream duplo (`brasil` + `identity`) e teste ponta-a-ponta local via `./deploy/k3s/integration-test.sh`.
4. **Backend PostgreSQL 16+ (Alta Escala MVCC)** — compile com `--features postgres` para separar `capiba_civic` e `capiba_identity` em bancos PostgreSQL dedicados com migrações versionadas e imagem OCI multi-arch assinada no GHCR.

---

## Governança, Modelo Econômico e Licença Híbrida

O Capiba opera como um **Comuns de Contrapoder Cívico** (*Civic Counterpower Commons*), formalizado em [docs/constituicao-e-modelo-de-negocio.md](docs/constituicao-e-modelo-de-negocio.md):

- **4 Cláusulas Pétreas**: zero receita/patrocínio/governança B2G ou de contratadas auditáveis; zero extração ou monetização de dados ou atenção; zero paywall para contrapoder popular; e direito garantido de *fork* pacífico (`ForkLocalLineage`) com custódia arquivística contínua (`L24`).
- **Sustentabilidade & Separação de Poderes**: associação civil/instituto sem fins lucrativos + Fundo Patrimonial (Lei nº 13.800/2019), teto de `<= 5%` por financiador (com trava ativa no `audit_ledger` e geração de pacote forense PQC em bloqueios `>= 10%`), proibição de porta giratória, contabilidade aberta no `audit_ledger` e serviços **B2Counterpower**. O mantenedor jurídico é separado da custódia criptográfica (`FROST t-of-n` rotativo) e do núcleo matemático puro selado.
- **Licença Híbrida**:
  - **`AGPL-3.0-only`** ([LICENSE-AGPL-3.0](LICENSE-AGPL-3.0)) em `crates/capiba-store/`, `crates/capiba-lakehouse/`, `crates/capiba-etl/`, `crates/capiba-federation/`, `crates/capiba-api/` e `web/` — bloqueia o fechamento comercial em nuvem (*GovTech*) ou a remoção das travas anti-captura.
  - **`MIT OR Apache-2.0`** ([LICENSE-APACHE-2.0](LICENSE-APACHE-2.0) e [NOTICE](NOTICE)) em `crates/capiba-stoch/`, `crates/capiba-core/` e `crates/capiba-wasm/` — garante auditabilidade máxima e reuso livre do núcleo puro `#![no_std]`/WASM (incluindo atribuição aos módulos internalizados do [stochology](https://github.com/0b3st4f3r4/stochology) em [NOTICE](NOTICE)).

---

## Documentação

| Documento | Para quem é | Conteúdo |
| :--- | :--- | :--- |
| **[Índice da Documentação](docs/README.md)** | Todos os públicos | Roteiro de leitura recomendado por perfil (cidadão, auditor, dev, operador). |
| **[Guia Ponta-a-Ponta para Humanos](docs/guia-ponta-a-ponta.md)** | Humanos, jornalistas, movimentos sociais, novos contribuidores | Explicação didática completa com capturas reais, GIFs, jornadas de uso e glossário sem jargão. |
| **[Arquitetura do Sistema](docs/arquitetura.md)** | Engenheiros e auditores de código | Os 8 crates, Matriz 3D/RACI, Algedonia, 2 Índices 4D + Codd, Enciclopédia Viva, IA Harness e PWA/WASM. |
| **[ADR: Lakehouse Estocológico](docs/arquitetura-lakehouse-estocologico.md)** | Arquitetos de dados e federação | Bronze CAS, Iceberg/Parquet zero-float, PMTiles HTTP 206, Grafo CSR, Vetorial Híbrido (Parquet + FTS) e portas OLTP/CivicSqlDb. |
| **[Matriz Nacional de Dados Oficiais](docs/matriz-dados-nacionais.md)** | Pesquisadores e engenheiros de dados | Contrato dos 6 Eixos (A–F), regras de omissão verificada e histórico de entregas. |
| **[Referência de API REST & CLI](docs/referencia-api-e-cli.md)** | Desenvolvedores e integradores | Mapa completo de endpoints `/api/*`, flags/subcomandos do `capiba-etl` e testes. |
| **[Operação, Hardening e Deploy](docs/operacao-e-deploy.md)** | SREs e mantenedores de nós | VPS BR + Docker + Caddy + S3, OpenTofu Magalu Cloud, Helm/k3s, Canary/mTLS e Postgres 16+. |
| **[Constituição e Modelo de Negócio](docs/constituicao-e-modelo-de-negocio.md)** | Governança, jurídico e conselhos | 4 Cláusulas Pétreas, B2Counterpower, tripartição de poderes e licença híbrida. |
| **[Validação Participativa Onda 2](docs/validacao-participativa-onda2.md)** | Pesquisa de campo, UX e conselhos | Amostragem estratificada (`N >= 60`, 5 macrorregiões, `n >= 30` baixa escolaridade), *Stop-the-Line*, fallback localizado e auditoria ética (`FieldProtocolSafetyAudit`). |
| **[Frontend PWA (`web/`)](web/README.md)** | Devs frontend e a11y | Estrutura CSS modular (Cobogó Solar), 27 temas UF, Voz Regional, Glossário, Fauna Cívica Regional, 34 módulos ES, `capiba_wasm.wasm`, offline DTN (Boto sem login) e `sw.js` (`capiba-shell-v73`). |
