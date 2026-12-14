# Arquitetura do Capiba

Documento técnico canônico da arquitetura do **Capiba** — plataforma cívica nacional de inteligência territorial, observabilidade 4D anti-sombra e algedonia antifraude, 100% implementada em **Rust** (edition 2024, **8 crates** no workspace, `#![forbid(unsafe_code)]` em todo o código de aplicação e núcleo) e desenhada para operar sobre **todos os 5.571 municípios e 27 Unidades Federativas do Brasil** sob a política de **Zero Dado Sintético em Produção**.

Para a visão didática ponta-a-ponta com capturas de tela veja [docs/guia-ponta-a-ponta.md](guia-ponta-a-ponta.md). Para o contrato completo das fontes oficiais (6 Eixos A–F) consulte [docs/matriz-dados-nacionais.md](matriz-dados-nacionais.md). Para a arquitetura detalhada das 5 camadas do Lakehouse e portas OLTP veja [docs/arquitetura-lakehouse-estocologico.md](arquitetura-lakehouse-estocologico.md). Para deploy enxuto em produção, hardening, backups Litestream e auditoria das âncoras Merkle PQC consulte [docs/operacao-e-deploy.md](operacao-e-deploy.md).

---

## 1. Visão Geral e Princípios de Desenho

```mermaid
flowchart LR
    subgraph ETL["1. capiba-etl (Ingestão Oficial Nacional)"]
        PUB["Fontes Oficiais Primárias<br/>IBGE · SICONFI · PNCP · QSA/RFB · TransfereGov<br/>CNES · INEP · SUAS · SIPIA · IPEA · MinC · TSE"]
        CON["common/ + connectors/ + national/ + lakehouse_sync.rs<br/>Zero Dado Sintético + SHA-256"]
        PUB --> CON
    end

    subgraph CORE["2. capiba-stoch + capiba-core (#![no_std]) + capiba-store"]
        TCB["TCB Puro (zero deps · zero float)<br/>CoddValue · Bitemporal · LPA2v · RawCpf · RawDeviceCoords<br/>SanitizedSummary · Leontief 4D · Divergência × Campo"]
        STORE["CivicOltpStore: SQLite WAL (54 tabelas · 23 triggers) ou Postgres 16+ (21 triggers)<br/>IdentityVaultStore isolado (9 tabelas · Argon2id · HMAC · 2FA/Gov.br)<br/>Ed25519 + ML-DSA-65 (FIPS 204)"]
        TCB --> STORE
    end

    subgraph LAKE_FED["3. capiba-lakehouse & capiba-federation"]
        LAKE["Bronze CAS · Iceberg/Parquet zero-float<br/>PMTiles HTTP 206 · Grafo CSR · Vetorial Híbrido"]
        FED["FROST t-of-n · HyParView 2PC · redb L24<br/>Watchdog Solar · ForkLocalLineage"]
    end

    subgraph API["4. capiba-api (Axum 0.8)"]
        SEC["security.rs + mtls.rs + CompressionLayer<br/>Brotli/Gzip · CSP + 'wasm-unsafe-eval' · HSTS · Rate-Limit"]
        ROUTES["16 grupos de rotas + privacy.rs + scheduler.rs + harness/<br/>Wiki 3 Superfícies · Regiões & Canal Seguro v2 · Cofre v2 · IA Estocológica"]
        SEC --> ROUTES
    end

    subgraph UX["5. PWA Zero-Build + capiba-wasm (web/)"]
        PWA["css/01..05 + uf-themes.css (27 UFs) + 34 módulos ES<br/>capiba_wasm.wasm (ABI v1) · offline-queue.js · sw.js (capiba-shell-v73)"]
    end

    CON --> STORE
    CON --> LAKE
    LAKE --> STORE
    STORE --> ROUTES
    LAKE --> ROUTES
    FED <--> ROUTES
    ROUTES <--> PWA
```

### Princípios Arquiteturais Invioláveis

- **Segurança por construção**: `#![forbid(unsafe_code)]` em todo o código de aplicação e núcleo (`capiba-wasm/src/abi.rs` concentra e isola a única fronteira FFI linear para WebAssembly, verificada em runtime por `boundary_tests`); tipos opacos `RawCpf` e `RawDeviceCoords` sem `Debug`, `Display`, `Clone` ou `Serialize` (verificados por doctests `compile_fail`); `SanitizedSummary` com construtor privado impondo guardrail ECA/LGPD antes de qualquer persistência.
- **Segregação física de identidade (LGPD)**: dados pessoais mínimos (`capiba_identity.db` ou banco Postgres dedicado `capiba_identity`) vivem isolados atrás do trait `IdentityVaultStore` (`9` tabelas), sem *foreign keys*, *joins* ou replicação para o banco cívico público (`51` tabelas) nem para o Lakehouse.
- **Determinismo e aritmética inteira**: zero ponto flutuante (`#![deny(clippy::float_arithmetic)]`) no núcleo TCB (`capiba-stoch` + `capiba-core`) e nas camadas Prata/Ouro do Lakehouse, usando ponto fixo `SCALE = 1_000_000` (ppm), valores monetários em centavos inteiros (`i64`) e semântica de 4 estados de Codd (`Known`, `ApplicableUnknown`, `Inapplicable`, `NotAskable`).
- **Eficiência energética e custo mínimo**: zero blockchain de consenso pesado e zero LLM no caminho crítico normativo; compressão HTTP **Brotli/Gzip** (`tower-http::CompressionLayer`) no `capiba-api`, assets em WebP, Modo Eco (respeito a `saveData`/conexão 2G sem baixar fotos), integridade garantida por hash-chain SHA-256 append-only, raízes de Merkle periódicas assinadas com esquema híbrido pós-quântico `ed25519+ml-dsa-65` e persistência local em SQLite WAL replicável via Litestream (ou PostgreSQL 16+ opcional).
- **Zero Dado Sintético em Produção**: cada dimensão só é pontuada com base em dados oficiais primários carimbados em `territory_data_provenance` (`ingested`, `entity_omission_verified`, `connector_pending`, `source_unavailable`). A fixture `offline_fixture/` existe apenas para testes determinísticos locais sem rede e não é executada pela CLI nem pelo `--brasil`.

---

## 2. Arquitetura dos 8 Crates do Workspace

### 2.1 `crates/capiba-stoch` e `crates/capiba-core` — Núcleo TCB Puro (`#![no_std]` + `alloc`, WASM)

Ambos são compiláveis para `wasm32-unknown-unknown`, com **zero dependências externas de terceiros**, `#![forbid(unsafe_code)]` e `#![deny(clippy::float_arithmetic)]`:

- **`capiba-stoch`** (núcleo formal estocológico internalizado): `core/` (`step`, `accept`, `diagnose`, `Thresholds`, `ControlTape`, `sha256`), `math/` (`mod.rs` com `CoddValue` e `ScaleKind::Ordinal`, `epistemic.rs`, `governance.rs` com `Bitemporal`, `vital.rs`, `paraconsistent.rs` com `FdeState` e `LPA2v`), `crdt/` (`RehabLattice`, `StoreCarryQueue`, `LeontiefEpochState`) e `disclosure.rs` (`Level1Cue` de 8 bits `<= 10 bits/s` e `Level2AuditDrilldown`).
- **`capiba-core`** (Base de Confiança Cívica):

| Módulo | Responsabilidade |
| :--- | :--- |
| `cpf.rs` | `RawCpf` opaco (módulo 11 oficial, conversão exclusiva para `CpfHash` via HMAC-SHA256 e `MaskedCpf` `***.***.***-XX`), normalização PT-ASCII (`normalize_pt_ascii`), `normalize_cep`, `hash_address` e `pseudonymize_actor`. |
| `geo.rs` | `RawDeviceCoords` opaco em micrograus inteiros, tabela cosseno inteira `0°..36°` cobrindo todo o território nacional, `approx_distance_meters`, `MAX_ACCEPTABLE_ACCURACY_M = 3_000` m e `MUNICIPALITY_MAX_RADIUS_M = 45_000` m. |
| `privacy.rs` | Guardrail determinístico ECA/LGPD (`sanitize_signal_text` → `SanitizedSummary` e `sanitize_prompt_text`) e regra única de supressão small-cell (`requires_small_cell_suppression_for_level` para `< 5 mil hab`, sub-municipal ou `pop == None`): bloqueia PII (CPF, telefone, e-mail, documentos) e redireciona relatos individuais envolvendo menores para **Disque 100 / 190**. |
| `algedonia.rs` | Pontuação algedônica determinística inteira (`compute_algedonic_score_x100`), máquina de camadas de confiança antifraude (`evaluate_next_trust_tier`), parada vital (`evaluate_vital_halt`), Mediação Coletiva Qualificada (`RegulatoryBody`, `PolicyCouncil`, `TCM`, deduplicação de garantidores), `SignalTargetSubjectKind` + quórum dual anti-sabotagem (Súmula 227 STJ), `CooptationBypassDecision` e regra exata `TCM` vs `TCE`. |
| `regional.rs` | Kernel regional zero-float sobre DAG multiescala (`Plano A` federativo × `Plano B` analítico `parent_id = NULL`): desacoplamento `80%` × `90%`, regra de blackout, `MetricAggregationSpec`, `EMANCIPATION_YEAR_BY_IBGE`, `historical_ibge_codd_status` (`NotAskable` pré-emancipação), ordem topológica folha-direta, `IntersectionalEquitySummary` (`intra_mun_sanitation_gap_ppm`, `favela_sanitation_gap_ppm`, escalonamento para RGI/RGInt em `< 5k` hab / `< 5` eventos) e `DiD` em 3 níveis estratificado em `i128`. |
| `participatory.rs` | Motor determinístico `#![no_std]` (`SCALE = 1_000_000`) da **Validação Participativa Onda 2** (§8.4): amostragem (`N >= 60`, 5 macrorregiões, `>= 50%` sem vínculo associativo, `n >= 30` baixa escolaridade), *Stop-the-Line* (`T1 >= 80%`, `T2–4 >= 75%`, zero jargão em `plainGuide: true`), `LocalizedVoiceFallbackDirective` por `(uf, biome_key)` e `FieldProtocolSafetyAudit`. |
| `reputation.rs` | Motor dos **2 Índices Transparentes** em `SCALE = 1_000_000`: Reputação 4D Anti-Sombra + Piso de Leontief (`compute_anti_shadow_reputation`, incluindo Decisão 2-A) e Índice de Resultado & Transparência Oficial (`compute_official_outcome_index`). |
| `capital.rs` | Detector de Divergência Financeira × Campo (`i64` centavos), Sistema 3\*, `FiscalEdgeKind` (`DeterministicKey`, `StructuralAffiliation`, `FungiblePool`, `OpaqueGap`), `DisbursementConnectorPending`, `clientelism_risk_alert`, `hub_capture_ratio_ppm` e `RegulatoryInertiaMetrics` (+ gate paralelo S1→S2/S3). |
| `civic_stoch.rs` | Ponte determinística do harness de IA (`step`, `accept`, `diagnose`, `FdeState`, 7 sítios de guarda `T1`–`T7`, `compute_harness_receipt_hash`). |
| `sha256.rs` & `ledger.rs` | SHA-256, HMAC-SHA256, comparação em tempo constante (`ct_eq`), encadeamento `compute_entry_hash`, verificação integral `verify_records` e cálculo de raiz de Merkle (`compute_merkle_root`). |

### 2.2 `crates/capiba-wasm` — Verificador Zero-Trust em WebAssembly

Expõe exatamente **7 exports lineares** (`step`, `accept`, `diagnose`, `vectors_hash`, `abi_version`, `capiba_sha256`, `capiba_verify_merkle_root`) sem importações externas, compilados em `web/wasm/capiba_wasm.wasm`. O único ponto que usa ponteiros crus (`abi.rs`) é isolado e auditado em tempo de execução por `boundary_tests`.

### 2.3 `crates/capiba-store` — Persistência OLTP Poliglota, Cofre LGPD & PQC

Opera sobre **SQLite WAL** (`bundled`, padrão) ou **PostgreSQL 16+** (`--features postgres`), por meio dos traits `CivicOltpStore` e `IdentityVaultStore` (`ports.rs`, `sqlite_adapter.rs`, `postgres_adapter.rs`, `conformance.rs`):
- **Schema Cívico (`sql/schema.sql` / `schema_postgres.sql`)**: **54 tabelas** + **23 triggers** no SQLite (**21** no PostgreSQL) de imutabilidade append-only, integridade RACI (`BEFORE INSERT` e `BEFORE UPDATE OF territory_id` federativo-only) e anti-ciclo (`trg_territories_no_self_parent` com `depth >= 2` + CTEs limitadas a `depth < 16`). Além das tabelas da Fase 1/P0 (`territory_meshes`, `territory_memberships`, `territory_closure`, `territory_rollup_snapshots` com `data_epoch_sha256` e gaps intraurbanos, `protected_signal_dead_drops` e embargo protetivo em `algedonic_signals`), a migração `0004` adiciona as **6 tabelas da Fase 2**: `authority_jurisdiction_meshes`, `fiscal_flow_edges`, `regulated_concessions`, `municipality_concessions`, `contract_target_territories` e `territory_flows` (além de `contractors.cnpj_root_8`, 8 novos `unit_kind` em `authority_units`, vínculo contrato/concessionária em `algedonic_signals`, e as tabelas de custódia/âncora `frost_consumed_nonces`, `frost_pending_nonces` e `merkle_anchors_log`).
- **Cofre LGPD Isolado (`sql/identity_schema.sql` / `identity_schema_postgres.sql`)**: **9 tabelas** fisicamente separadas (`citizen_accounts`, `citizen_sessions`, `citizen_temporary_stays`, `citizen_profile_updates`, `territorial_pass_daily_counters`, `citizen_email_challenges`, `govbr_oauth_states`, `govbr_pending_signups`, `schema_migrations`).
- **Segurança & PQC (`pqc.rs`, `auth_repo.rs`, `vault_repo.rs`)**: senhas com **Argon2id**, CPF somente como `HMAC-SHA256`, 2FA OTP por e-mail, Gov.br OIDC PKCE, passes territoriais cegos, Cofre Temporal v2 (`temporal_vault_seals` com `protective_mode` assinado em `capiba:vault:v2` e `seal_salt` CSPRNG 32 B jamais persistido no `audit_ledger`) e assinatura híbrida `ed25519+ml-dsa-65` (`fips204`).
- **Repositórios Modulares**: `db.rs`, `error.rs`, `reputation_repo.rs` (Diagnóstico 4D Anti-Goodhart, snapshots estocológicos `territory_stoch_snapshots` e `digital_coercion_shadow_flag` via `anatel_sombra_digital_flag` + `mte_lista_suja_empregadores_total`), `official_index.rs` (`capacity_constrained_gaps` desacoplado de `pending_connectors` + `capacity_support_needed`), `comparison_repo.rs`, `algedonia_repo.rs`, `routing_repo.rs`, `territory_repo.rs`, `geo_repo.rs`, `capital_repo.rs`, `ledger_repo.rs`, `notifications_repo.rs` e `federation_sync_repo.rs`.

### 2.4 `crates/capiba-lakehouse` e `crates/capiba-federation`

- **`capiba-lakehouse`** (5 camadas públicas zero-PII): `bronze.rs` / `s3_bronze.rs` (CAS imutável por `payload_sha256`), `iceberg.rs` / `iceberg_parquet.rs` (Prata/Ouro Arrow+Parquet zero-float + `gold_regional_rollups` particionado + ponte estática `historical_ibge.rs` `1989 -> 2017` sem `IBGE 1989` no OLTP), `geo.rs` + `contextual_layers.rs` (`PMTiles v3` + camadas vetoriais ponto-em-polígono `COUNT` exato sem rateio por área), `graph/` (grafo societário `CSR` epistêmico + `analyze_regional_overlap`) e `vector.rs` (busca híbrida BM25 + vetorial multi-região via `territory_ids`/`source_ref_prefix` sob quarentena estocológica).
- **`capiba-federation`**: protocolo de pertencimento `HyParView` 2PC, DKG distribuído, assinatura de limiar **FROST `t-of-n`** + cotas geopolíticas/anti-Sybil **12-de-20** (`quotas.rs`), recuperação **Shamir `2-de-3` / `3-de-4`** (`shamir.rs`) e co-assinatura `ML-DSA-65` (`frost.rs`, `protocol.rs`), custódia bitemporal durável em `redb` (`custody/`), `AllostaticCareLedger` / `EmergencyLease` / `ForkLocalLineage` (`governance.rs`, `emergency.rs`), watchdog solar energético (`solar.rs`) e métricas lock-free (`metrics.rs`).

### 2.5 `crates/capiba-etl` — Pipeline ETL Nacional Modular

Organizado por responsabilidade técnica e por fonte oficial primária (`--brasil`, `--sync-*`, `--import-*`, `--sync-lakehouse`, `--export-corpus-bundle`, `--apply-corpus-bundle`, subcomandos `purge-synthetic`, `migrate-identity`, `sync-tse-dump`, `re-enrich-offline`, `sync-hero-bank`):

- `common/`: `http.rs`, `hash.rs`, `csv.rs`, `neighborhood_match.rs` e `provenance.rs`.
- `connectors/`: `ibge.rs`, `ibge_neighborhood_geometries/`, `siconfi.rs`, `pncp.rs`, `qsa.rs`, `amendments.rs`, `cnes.rs`, `suas.rs`, `oscs.rs`, `inep.rs`, `sipia.rs`, `cultural_maps.rs`, `federal_senate.rs`, `chamber_deputies.rs`, `tse.rs`, `outcomes.rs`, `channels.rs` e `hero_bank.rs` (com `54` conectores modulares ativos).
- `national/`: `national/orchestrator/` e `city_detail.rs`.
- `lakehouse_sync.rs`, `corpus_bundle.rs`, `maintenance.rs` e `offline_fixture/` (exclusivo para testes sem rede).

### 2.6 `crates/capiba-api` — Servidor HTTP Axum 0.8 Modular

- `lib.rs`, `main.rs`, `state.rs`, `error.rs`, `dto.rs`: composição do `Router`, execução assíncrona via `CivicOltpStore`, `IdentityVaultStore` e `CivicSqlDb` (zero `run_db` nas rotas), tradução de `ApiError` (`422` ECA/LGPD, `403` elegibilidade territorial, `429` rate-limit) e shutdown gracioso com `PRAGMA wal_checkpoint(TRUNCATE)` em modo SQLite.
- `routes/` (16 grupos de rotas + helper `privacy.rs`): `health.rs`, `search.rs`, `auth.rs`, `territories.rs`, `routes/city_wiki/` (Enciclopédia Viva nas 3 Superfícies), `hero_image.rs`, `regions.rs` (leitura 100% *read-only* de rollups e drilldown multiescala), `safe_channel.rs` (Canal Seguro v2 com `Cache-Control: no-store`, *trial decryption*, `box_quota_hmac` e FIFO `<= 64`/bucket), `routes/signals/`, `reputation.rs`, `capital.rs`, `ledger.rs`, `lakehouse.rs`, `routes/federation/`, `vault.rs` (`capiba:vault:v2`) e `notifications.rs`; `privacy.rs` centraliza a supressão small-cell (`< 5 mil hab`, sub-municipal ou `pop == None`) em 6 endpoints públicos (`list_signals`, `similar_signals`, `get_signal_detail`, `signal_dispatch_pack`, `territory_dossier`, `get_region_drilldown_db`), imune a `?include_anomalies=true`.
- `security.rs` & `mtls.rs`: CSP estrita com `'wasm-unsafe-eval'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, HSTS condicional, CORS explícito, rate-limiting por IP, guarda `read_replica` e validação mTLS por fingerprint SHA-256.
- `llm.rs` & `harness/`: proxy multi-provedor (DeepSeek, OpenAI, Anthropic, Gemini, OpenRouter, Groq, Mistral, xAI, Ollama/LM Studio) acoplado ao Harness Estocológico `stochology-v1` com seleção estratificada, escopo regional unimesh (`resolve_regional_harness_scope_db` + `PublicDocuments` multi-região incluindo gazetas `qd:` do `Querido Diário` rotuladas como não-causais), `falsifier` imutável, verificação de citações e `NoGroundedEvidence`.
- `scheduler.rs`, `federation_client.rs` & `sync.rs`: jobs periódicos de QSA/Lakehouse, âncoras Merkle PQC em JSONL, polling solar/alostático, replicação S2 e cerimônias FROST distribuídas.

---

## 3. Matriz 3D de Competências, RACI Cívico e Anti-Captura

Para que cada sinal chegue exatamente às autoridades com poder legal e operacional no município correto, o roteamento determinístico (`routing_repo.rs` + `competence_routing_rules`) cruza **4 dimensões** com **isolamento territorial rigoroso** (zero vazamento de autoridades entre municípios):

```mermaid
flowchart TD
    IN["Entrada Cidadã<br/>Equipamento/Território + Macrocampo + Natureza"]
    RACI["Roteamento Determinístico (Matriz 3D)<br/>10 Macrocampos LOA × 6 Naturezas × 4 Esferas"]
    S1["Estágio 1 — Operacional<br/>Executor Primário + Conselho/CT Articulador"]
    S2["Estágio 2 — Controle Político e Interno<br/>Chefia Executiva · Controladoria/Ouvidoria<br/>Comissão Temática + Top-3 Parlamentares TSE do Território"]
    S3["Estágio 3 — Provocação Jurídica e Contas<br/>Ministério Público · Defensoria Pública<br/>Tribunal de Contas (TCE/TCU) + Foro Judicial (reference_only)"]
    S4["Estágio 4 — Escalonamento Federativo / Sistêmico<br/>Secretaria Estadual · Ministério · Congresso · MPF · TCU"]
    OK["Resolução Confirmada em Campo<br/>(resolved_confirmed)"]

    IN --> RACI --> S1
    S1 -- "Confirmado pela comunidade" --> OK
    S1 -- "SLA vencido ou resposta contestada" --> S2
    S2 -- "Confirmado pela comunidade" --> OK
    S2 -- "SLA vencido ou resposta contestada" --> S3
    S3 -- "Falha sistêmica / cofinanciamento" --> S4
```

### 3.1 Os 10 Macrocampos LOA (Portaria MOG nº 42/1999)

Cada macrocampo vincula linguagem popular aos códigos oficiais de Função/Subfunção orçamentária (permitindo cruzamento automático com SICONFI, PNCP e Tribunais de Contas):

| Código (`policy_domains`) | Rótulo Popular | Função/Subfunção LOA |
| :--- | :--- | :--- |
| `infancia_juventude` | Infância, Juventude e Conselho Tutelar | `14.243` |
| `educacao` | Creches, Escolas e Educação | `12` (`365`, `361`, `362`, `364`) |
| `saude` | Postos de Saúde, Hospitais e Saúde Mental | `10` (`301`, `302`) |
| `assistencia_social` | CRAS, CREAS, Benefícios e Direitos Humanos | `08` / `14` |
| `cultura_esporte_lazer` | Cultura, Esporte e Lazer Comunitário | `13` / `27` |
| `infraestrutura_saneamento_habitacao` | Água, Esgoto, Drenagem, Moradia e Ruas | `15` / `16` / `17` |
| `mobilidade_transporte` | Ônibus, Metrô, Calçadas e Trânsito | `26` |
| `seguranca_ordem_publica` | Segurança Comunitária e Ordem Pública | `06` |
| `meio_ambiente_defesa_civil` | Meio Ambiente, Encostas, Árvores e Clima | `18` / `06.182` |
| `orcamento_integridade_administracao` | Obras Paradas, Orçamento, Ouvidoria e Conduta | `01` / `04` |

### 3.2 Naturezas da Demanda (`demand_nature` — 6 tipos) e Esferas (`federative_sphere` — 4 níveis)

- **6 Naturezas**:
  1. `service_or_infrastructure_gap` (déficit de serviço/estrutura → Executor Executivo + Conselho/CT);
  2. `rights_omission_or_denial` (omissão grave reiterada → Executor + Conselho/CT + janela curta para MP/Defensoria);
  3. `normative_or_budget_need` (nova lei/verba → Legislativo: Comissão Temática + Top-3 Parlamentares TSE + Planejamento/Orçamento);
  4. `institutional_misconduct` (conduta/irregularidade do próprio órgão → **regra anti-conflito de interesse**: aciona diretamente Controladoria/Ouvidoria Externa, Conselho Supervisor, MP e Tribunal de Contas, nunca apenas o órgão reclamado);
  5. `judicial_order_noncompliance` (descumprimento de decisão/TAC/ACP → MP/Defensoria + referência expressa à Vara/Tribunal competente);
  6. `community_partnership` (parcerias/mutirões → Conselho/CT + Unidade Regional + Comissão/Frente Parlamentar).
- **4 Esferas**: `sub_municipal`, `municipal`, `state` e `federal` — inferidas automaticamente a partir do equipamento selecionado em `public_facilities.managing_sphere`.

### 3.3 RACI Cívico, Inércia Judicial e Anti-Captura

- **Legislativo sem efeito espectador**: combina a **Comissão Permanente** do macrocampo com os **Top-3 parlamentares mais votados no território** segundo dados oficiais do TSE (`mandate_territory_votes`).
- **Inércia judicial (`reference_only` / `judicial_forum_ref`)**: em respeito ao desenho constitucional, Promotorias do MP, Núcleos Coletivos da Defensoria, Controladorias e Tribunais de Contas recebem provocação direta (`legal_guarantor` / `audit_control`); Varas e Tribunais figuram como **referência de foro judicial competente** (`reference_only`) para subsidiar ações coletivas ou monitoramento de sentenças (falhas administrativas do Judiciário seguem para Corregedoria/CNJ).
- **Anti-captura garantida no banco**: alvos derivados da matriz recebem `assignment_origin = 'matrix_rule'` e são protegidos por **trigger SQLite anti-remoção** em `signal_authority_targets`, impedindo blindagem política. Organizações populares verificadas podem apenas adicionar co-responsáveis (`community_org_addition`) com justificativa gravada no `audit_ledger`.

---

## 4. Algedonia Antifraude, Privacidade e Inclusão Habitacional

### 4.1 Fronteira ECA/LGPD e Zero PII/GPS Persistido

O Capiba trata **exclusivamente sinais coletivos, estruturais e de ouvidoria de serviço público**:

- Todo relato passa por `privacy::sanitize_signal_text`, que retorna `SanitizedSummary` (construtor privado) ou bloqueia com HTTP `422` ao detectar PII (CPF, telefone, e-mail, documentos) ou termos de violação individual envolvendo crianças/adolescentes, exibindo redirecionamento imediato para **Disque 100**, **190** e atendimento sigiloso do Conselho Tutelar.
- **CPF e GPS nunca são persistidos em claro**: `RawCpf` produz apenas `cpf_hash` (HMAC-SHA256 com `CAPIBA_SALT`) e máscara `***.***.***-XX`; `RawDeviceCoords` é consumido **100% em memória** (para validação territorial e detecção automática de cidade via `POST /api/location/auto-city`), com zero gravação de latitude/longitude do cidadão.

### 4.2 Conta Cidadã Soberana, Inclusão Habitacional e Estadias Temporárias

- Leitura 100% pública; criação de sinais e adesão `"Eu também passo por isso!"` (`POST /api/signals/{id}/me-too`) exigem conta cidadã com CPF único (login soberano sempre ativo + suporte plugável a Gov.br OIDC via `GET /api/auth/govbr/config`).
- **Três situações habitacionais com igual dignidade**:
  1. `fixed_residence`: residência fixa (CEP + logradouro em hash + território resolvido);
  2. `unhoused_vulnerability`: situação de rua / vulnerabilidade habitacional (CEP e rua **opcionais**, vínculo opcional a CRAS/Centro Pop);
  3. `unhoused_nomadic_choice`: sem moradia fixa por escolha / nômade (CEP e rua **opcionais**, vínculo à região atual).
- **Mobilidade (`citizen_temporary_stays`)**: estadias temporárias de `1..=90` dias (revogáveis a qualquer momento) habilitam participação transparente em outro município durante viagem ou deslocamento.

### 4.3 Camadas de Confiança, Anti-Spam e Anti-Maquiagem

```mermaid
stateDiagram-v2
    [*] --> logged: Protocolo CAP + audit_ledger SHA-256 imediato
    logged --> flagged_anomaly: Burst anômalo detectado na janela
    logged --> corroborated: 1 OSC verificada OU >= 3 moradores distintos
    flagged_anomaly --> corroborated: Validado por OSC local verificada
    corroborated --> alert_ready: Score algedônico >= 800 (8.00)
    alert_ready --> dispatched: Ofício PQC (dispatch-pack) protocolado
    dispatched --> response_under_review: Resposta oficial registrada (nunca encerra só)
    response_under_review --> resolved_confirmed: Confirmação comunitária em campo
    response_under_review --> escalated: Contestação com evidência (estágio +1)
    dispatched --> escalated: SLA expirado sem resposta
```

- **Sem censura prévia, sem ruído**: todo sinal aceito pelo guardrail entra imediatamente no `audit_ledger` (protegido por triggers `BEFORE UPDATE` e `BEFORE DELETE`), mas somente sinais a partir de `corroborated` ganham peso operacional e geram alertas.
- **Pontuação algedônica inteira (`algedonia.rs`)**: `score_x100 = severity * (100 + 50 * min(citizens, cap) + 200 * orgs) * (100 + sla_overdue_pct) / 100` (limiar padrão `alert_score_x100_threshold = 800`, janela de burst `60` min / `5` sinais não verificados). Sinais marcados como `flagged_anomaly` só limpam mediante validação de organização popular local verificada.
- **Anti-maquiagem**: uma resposta oficial move o sinal apenas para `response_under_review`. O encerramento (`resolved_confirmed`) exige validação comunitária em campo; contestação fundamentada (`contest`) dispara escalonamento imediato (`escalated`, estágio +1).
- **Fechamento de laço desacoplado de adesão**: `GET /api/signals/{id}/dispatch-pack` gera ofício formal assinado com `ed25519+ml-dsa-65`, acompanhado de canais oficiais validados exclusivamente sob domínios públicos brasileiros (`.gov.br`, `.leg.br`, `.mp.br`, `.jus.br`, `.def.br`, `.tc.br`), permitindo protocolo imediato via Fala.BR, SEI, ouvidorias e MP.

### 4.4 Cofre Temporal Anti-Retaliação & Passes Territoriais Cegos

- **Cofre Temporal v2 Anti-Retaliação (`/api/vault/seal`, `/api/vault/verify/{seal_id}`)**: sela a prova de anterioridade de qualquer arquivo (`SHA-256` calculado **100% no navegador**, zero upload, zero login e zero PII), assinada no protocolo `capiba:vault:v2` vinculando `protective_mode` à assinatura Ed25519 do dispositivo (blindagem automática em municípios `< 5 mil hab` e territórios sub-municipais), devolvendo `seal_salt_hex` (CSPRNG 32 B gerado no servidor) exclusivamente no recibo privado (nunca gravado no `audit_ledger`), contrassinada em `ed25519+ml-dsa-65` e espelhada na fita bitemporal `CustodyLedger` (`redb`).
- **Canal Seguro v2 (`/api/safe-channel/feed`, `/api/safe-channel/messages`)**: canal dead-drop anônimo em 8 super-buckets (`super_bucket = digest[0] & 0x07`), envelope binário Base64url (`version=2 | epk:65B | iv:12B | ct+tag`), derivação `HKDF-SHA256` + AAD, padding discreto (`128/512/1024/2048/4096 B`), *trial decryption* no cliente sem expor `box_id`, cursor `bucket_seq` e granularidade exclusiva `day_epoch` (zero timestamp em segundos no feed), controle anti-flood `box_quota_hmac` + FIFO `<= 64` mensagens por bucket e `Cache-Control: no-store`.
- **Passes Territoriais Cegos (`/api/auth/pass-broker/{info,issue}`)**: desacoplam o IdP soberano (`capiba_identity.db`) dos nós consumidores/réplicas, emitindo passes de elegibilidade territorial verificáveis contra `CAPIBA_TRUSTED_IDP_PUBKEYS` sem expor o CPF entre nós federados.

---

## 5. Diagnóstico 4D Anti-Goodhart, Enciclopédia Viva e Sistema 3\*

Para eliminar a Lei de Goodhart e impedir que médias ou omissões mascarem colapsos localizados, o Capiba combina a **Enciclopédia Viva das 3 Superfícies** (`/api/territories/{id}/wiki`: `S_vital`, `S_epi`, `S_gov`), leitura **não-comparativa** na vitrine principal (`DEC-003`) e **dois índices transparentes complementares** em aritmética inteira (`SCALE = 1_000_000`):

### 5.1 Índice 1 — Nota de Responsividade Cívica (Reputação 4D Anti-Sombra + Piso de Leontief)

Agregada de baixo para cima em equipamentos públicos, órgãos, territórios e mandatos (`compute_anti_shadow_reputation`):

1. **3 eixos não-compensatórios**: `resolution_confirmed_ppm` (resolução confirmada em campo), `sla_compliance_ppm` (cumprimento de prazo) e `response_integrity_ppm` (respostas oficiais não contestadas por maquiagem).
2. **Piso de Leontief (`min` dos 3 eixos) + Semântica Codd + Decisão 2-A**:
   - `insufficient_data` quando `< 3` sinais corroborados (`DEFAULT_MIN_QUORUM = 3`);
   - **Decisão 2-A**: havendo quórum elegível com `responses_total == 0` (`response_integrity_ppm = None` → `ApplicableUnknown / A-mark`), o teto fica contido em `boundary` ("Em Alerta") até haver resposta auditável;
   - `interior` ("Regular"): `>= 750_000` ppm (`>= 75%`);
   - `boundary` ("Em Alerta"): `450_000..=749_999` ppm (`45%–74.9%`);
   - `collapse` ("Crítico"): `< 450_000` ppm (`< 45%`).
3. **Vereditos independentes por eixo (`axis_verdicts`)** + **Detector de Zona de Sombra (`shadow_masking_risk`)**: acende alerta sempre que eixos não-restritivos (`above floor`) também estão degradados (`< 75%`) ou o espalhamento entre melhor e pior eixo atinge `spread_ppm >= 300_000` (`30 p.p.`).
4. **Derivada temporal Δ (`rapid_degradation_alert`)** + **Dispersão entre subunidades (`subunit_dispersion`)**: dispara alerta imediato diante de queda recente `>= 150_000` ppm (`15 p.p.`), mesmo acima de `75%`, sempre exibido junto ao **Selo de Carga Estrutural** (dados IBGE + cobertura de rede) e ao enquadramento `v_struct × v_op` para separar omissão de gestão de subfinanciamento crônico.

### 5.2 Índice 2 — Índice de Resultado & Transparência Oficial (`compute_official_outcome_index`)

Avalia entregas objetivas do município combinando **fontes oficiais primárias** (IDEB 2023 anos iniciais/finais, Mortalidade Infantil SIM 2022, saneamento adequado e alfabetização Censo 2022, execução orçamentária LOA SICONFI):

- Normaliza cada indicador real presente para `0..=1_000_000` ppm (`base_outcome_ppm`, ou `not_audited` quando 0 métricas oficiais estão presentes).
- **Regra inviolável de justiça estatística**:
  - **Penaliza exclusivamente `entity_omission_verified`**: `-120_000` ppm por fonte omitida pelo ente público (`OPACITY_PENALTY_PER_OMISSION_PPM`), com teto de `-600_000` ppm (`MAX_OPACITY_PENALTY_PPM`), sinalizando `opacity_alert = true` (`opacity_penalized`).
  - **Jamais penaliza `connector_pending` nem `source_unavailable`**: contabilizados apenas em `not_audited_sources_count` como "Não Auditado".
- Sem opacidade verificada, classifica em `strong_outcomes` (`>= 750_000`), `moderate_outcomes` (`>= 500_000`) ou `critical_outcomes` (`< 500_000`).

### 5.3 Rastreabilidade do Capital, Divergência Financeira × Campo e Sistema 3\*

Todos os valores financeiros são persistidos em **centavos inteiros (`i64`)** nas tabelas `contractors` (5º perfil público factual — CNPJ), `public_contracts`, `contract_facilities`, `budget_execution_loa`, `contractor_partners_qsa` (sócios compartilhados e coincidências nominais com `mandates` marcadas para checagem de homonímia) e `parliamentary_amendments`:

- **Detector de Divergência Financeira × Campo (`capital.rs` → `capital_divergence_alert`)**: aciona automaticamente quando há desembolso/aditivo elevado (`paid_ratio_ppm >= 600_000` [≥ 60%] ou `amendment_ratio_ppm >= 150_000` [≥ 15%]) simultâneo a falhas corroboradas em campo (`>= 2` sinais corroborados ou `>= 2` equipamentos afetados), ou irregularidade confirmada em vistoria S3\* com pagamento `>= 60%`. Anexa CNPJ, contrato e valores ao dossiê/ofício e aciona o ramo de Controle Financeiro (`CGM/CGE/CGU`, `TCE/TCU`, `MP Patrimônio Público`).
- **Auditoria Proativa de Silêncio — Sistema 3\* (`field_audits_s3star` + `GET /api/audit/silent-high-value`)**: identifica contratos de alto valor (`>= R$ 500.000,00`, `HIGH_VALUE_SILENCE_CENTS = 50_000_000`) com zero relatos e zero vistorias (`unverified_high_value_silence`), criando fila prioritária de vistoria comunitária (`regular_verified`, `irregularity_found`, `access_denied`) gravada de forma imutável no `audit_ledger`.

---

## 6. Arquitetura do PWA Zero-Build (`web/`) e Verificador WASM

Interface mobile-first servida diretamente pelo `capiba-api` sem bundler, transpilador ou dependência externa de runtime, usando **ES Modules nativos**, **WASM Zero-Trust** e **conformidade total com a CSP estrita**:

- **Orquestrador fino & Estilos Modulares**: `web/app.js` conecta callbacks de navegação e listeners globais; estilos divididos em `web/css/01-tokens.css` .. `05-a11y-utilities.css` + `web/uf-themes.css` (27 temas estaduais × claro/escuro/contraste).
- **34 Módulos ES em `web/js/`**:
  - Base compartilhada: `state.js`, `format.js` (inclui notação matemática `<sub>`/`<sup>` via `formatMathHtml`), `api.js`, `runtime-config.js`, `uf-theme.js`, `regional-voice.js` (divisões territoriais reais, saudação solar e variações regionais alinhadas ao VOLP), `glossary.js` (Glossário em Linguagem Simples via HTML Popover API nativo + botões flutuantes `?` / Voltar ao topo), `fauna.js` (Catálogo da Fauna Cívica Regional: 5 papéis funcionais por macrorregião — Carcará/NE, Boto/N, Tamanduá-bandeira/CO, João-de-barro/SE e Quero-quero/S — sem gamificação pela Cláusula Pétrea II e com fallback neutro Onda 2), `methodology.js` (fichas metodológicas e alertas de subnotificação inversa/falácia ecológica), `logo-theme.js`, `accessibility.js` (inclui Modo Explicativo, Voz Regional e Modo Eco).
  - Autenticação, Criptografia & Omnibox: `auth.js`, `device-crypto.js`, `pass-broker.js`, `pass-broker-page.js`, `omnibox.js`, `omnibox-ai.js`, `notifications.js`.
  - Território & Enciclopédia Viva: `territory.js`, `territory-map.js`, `territory-dossier.js` (mapa multicamada RPA/Subprefeitura/Região Administrativa/Distrito/Bairro/Rural, Resumo em 30s, Meus Lugares em `localStorage`, proveniência dos 6 eixos e selo `municipal_fallback`), `city-wiki.js` (3 Superfícies), `city-hero-bank.js` + `solar-ephemeris.js` (biomas, curadoria WebP, paisagem exclusiva + contorno geográfico IBGE por cidade, e ciclo solar NOAA/Meeus), `map-br.js` (27 UFs SVG + comparador com grupos de pares).
  - Controle Social, Capital & Auditoria: `signals.js`, `reputation.js` (Diagnóstico 4D Anti-Goodhart), `capital.js`, `curation.js`, `curation-dispatch.js`, `vault.js` (Cofre Temporal Pré-Retaliação 100% local), `federation.js`, `wasm-verifier.js` e `wasm-fallback.js` (consome `web/wasm/capiba_wasm.wasm` para verificar hash-chain, raízes de Merkle e paridade matemática).
- **Offline-first sem PII (`web/offline-queue.js` + `web/sw.js`)**:
  - `offline-queue.js` persiste rascunhos pendentes em IndexedDB (fila DTN store-carry-forward com alerta de saturação tipo Kingman) sem armazenar CPF nem GPS, destravando sincronização de pacotes pré-assinados (**Boto**) mesmo sem login do portador e preservando metadados de coleta comunitária **Carcará** (`carcara_collected`, `carcara_verbal_consent`).
  - `sw.js` (`capiba-shell-v73`) faz pré-cache do app shell completo (HTML, CSS modular, `uf-themes.css`, `app.js`, `offline-queue.js`, `capiba_wasm.wasm`, `assets/hero/manifest.json` e todos os módulos `web/js/*.js`) além de leitura offline do catálogo DTN.
- **Fauna Cívica Regional & Trilha Carcará (`carcara_collected`)**:
  - Além da **Capivara** (plataforma nacional), cada macrorregião nomeia um papel prático de controle social (sem pontos, medalhas ou placares — Cláusula Pétrea II): **Carcará** (`NE`, Coletor Comunitário), **Boto** (`N`, Portador Offline DTN), **Tamanduá-bandeira** (`CO`, Vistoriador Proativo S3\*), **João-de-barro** (`SE`, Articulador de Ofícios PQC & Verificador WASM) e **Quero-quero** (`S`, Sentinela Anti-Maquiagem em Campo).
  - Na trilha **Carcará**, o cidadão cadastrado ativa o opt-in com aceite explícito do Termo Carcará (`citizen_accounts.carcara_*`), mantendo a elegibilidade territorial atual (município base ou estadia temporária). O relato entra em `trust_tier = 'carcara_collected'` com `carcara_verbal_consent = 1`, assinado criptograficamente com `|carcara=1|consent=1` e passe PQC `actor_carcara_enabled = true`: 1 Carcará não fecha quórum sozinho nem dribla a Súmula 227 STJ; o sinal sobe a `corroborated` apenas com cidadãos cadastrados distintos, OSC verificada ou outros Carcarás distintos. **Cofre Temporal v2** e **Canal Seguro v2** permanecem estritamente neutros e sem login.
- **Segurança no cliente**: CSP `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; frame-ancestors 'none'`, zero `<script>` inline, zero handlers HTML `on*=`, zero `eval`/`Function` JS e uso obrigatório de `escapeHtml` em todo dado dinâmico renderizado.
