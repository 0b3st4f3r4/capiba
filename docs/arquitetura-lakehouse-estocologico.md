# ADR: Arquitetura do Lakehouse Estocológico e Armazenamento Poliglota do Capiba

> **Status**: Aceito (Documento Canônico de Arquitetura — Dezembro/2026)  
> **Decisões Normativas Incorporadas**: `1-A` (Iceberg JSONL + Arrow/Parquet zero-float), `2` (Portas OLTP SQLite/PostgreSQL + `IdentityVaultStore` isolado + `CivicSqlDb`), `3` (PMTiles v3 + Grafo CSR Rust + Vetorial Híbrido `ParquetVectorStore` acoplado ao harness LLM), e **Decisão 2-A** (`responses_total == 0` limita o teto reputacional a `Boundary`). *(Evolução futura opcional: motor SQL DataFusion e formato `.lance` nativo.)*

---

## 1. Contexto e Invariantes Estocológicas / Constitucionais

O Capiba opera sobre os **5.571 municípios e 27 UFs do Brasil** cruzando os **6 Eixos Oficiais (A–F)** ([matriz-dados-nacionais.md](matriz-dados-nacionais.md)), custódia arquivística `L24` ([constituicao-e-modelo-de-negocio.md](constituicao-e-modelo-de-negocio.md)) e o núcleo matemático puro `#![no_std]` em `crates/capiba-stoch` + `crates/capiba-core`.

Qualquer paradigma de armazenamento ou recuperação vetorial no Capiba deve satisfazer **cinco invariantes inegociáveis**:

1. **Cláusula Pétrea IV (`ForkLocalLineage` + `L24`)**: os dados públicos residem em formatos abertos baseados em arquivos portáteis e verificáveis por hash (`SHA-256` / raízes Merkle `ed25519+ml-dsa-65`), permitindo espelhamento e *fork* pacífico por sindicatos, universidades e observatórios sem infraestrutura proprietária.
2. **Cláusula Pétrea II (Segregação Física Zero-PII)**: o Lakehouse é **100% público e zero-PII**. Dados cidadãos (`capiba_identity.db`: `cpf_hash`, sessões, OTP, passes cegos) vivem exclusivamente atrás de `IdentityVaultStore`, sem *foreign keys*, *joins* ou replicação para o Lakehouse ou para embeddings.
3. **Semântica Codd de 4 Estados (`CoddValue`)**: `NULL` ambíguo é proibido em métricas oficiais e reputacionais. Toda métrica carrega explícita ou estruturalmente o par `(value_i64, codd_tag_u8)` (`0 = Known`, `1 = ApplicableUnknown / A-mark`, `2 = Inapplicable / I-mark`, `3 = NotAskable`) + `territory_data_provenance`.
   - **Decisão Normativa 2-A**: quando um ente possui sinais elegíveis (`eligible_signals >= min_quorum`) mas `responses_total == 0` (`response_integrity_ppm = None` → `ApplicableUnknown`), o veredito de reputação 4D fica limitado ao teto `Boundary` ("Em Alerta — A-mark") até haver resposta oficial auditável (nunca emite `Interior` sobre apenas 2 eixos).
4. **Aritmética Inteira Determinística (`SCALE = 1_000_000`)**: o schema analítico e os snapshots proibem `FLOAT`/`DOUBLE` em métricas normativas. Taxas são persistidas em `*_ppm` (`i64`), moeda em `*_cents` (`i64`) e coordenadas brutas em micrograus inteiros (`i64`).
5. **Separação Ontológica (`step` ≠ `accept` ≠ `diagnose`) & Bitemporalidade (`valid_time × system_time`)**:
   - Retificações retroativas (SICONFI, PNCP, INEP) geram novos snapshots imutáveis sem destruir o passado, alimentando `governance::Bitemporal` (`ex_ante`, `kairos`, `ex_post`) e `core::diagnose(&Trajectory)` (`absorbed`, `ruin_step`, `theta_basin`).
   - A divulgação síncrona ao operador respeita o teto `<= 10 bits/s` via `Level1Cue` (1 byte = 8 bits: `Regime 3b | Eixo 2b | Algedônico 1b | Codd 2b`), relegando diagnósticos forenses ao Nível 2.

---

## 2. Topologia Poliglota em 5 Camadas

```mermaid
flowchart TB
    subgraph PRIV["Plano Privado Isolado (LGPD — Fora do Lakehouse)"]
        ID["IdentityVaultStore<br/>capiba_identity.db (SQLite 0600) ou Schema Segregado<br/>Argon2id · cpf_hash · Sessões · Passes Cegos"]
    end

    subgraph LAKE["Lakehouse Público Estocológico (crates/capiba-lakehouse · Zero-PII · INT64 · Codd)"]
        BRONZE["1. Bronze CAS Imutável (LocalFS / Garage S3 + Espelho CAR/IPFS)<br/>Dumps brutos IBGE · SICONFI · PNCP · QSA · TSE · INEP · CNES · SUAS<br/>Endereçados por payload_sha256"]
        SILVER["2. Prata (Apache Iceberg v2/v3 + Parquet Zstd + GeoParquet)<br/>Tabelas Bitemporais (valid_time × system_time)<br/>Pares (value_i64, codd_tag_u8) · Nós/Arestas QSA×PNCP×TSE"]
        GOLD["3. Ouro (Lakehouse Sync + UDFs Pure-TCB capiba-stoch)<br/>widen_before_seal · LPA2v · Bitemporal · ReserveDynamics · core::diagnose<br/>Gera TerritoryStochSnapshot + Grafo CSR + PMTiles v3"]
        LANCE["4. Vetorial + FTS Híbrido (LocalHybridVectorStore + ParquetVectorStore)<br/>5 Coleções Zero-PII + EmbeddingSpec versionado<br/>Sob quarentena estocológica (Ordinal + FdeState::Neither/Both)"]
        BRONZE --> SILVER --> GOLD
        SILVER --> LANCE
    end

    subgraph SERVE["Plano Operacional & Custódia (Baixa Latência)"]
        OLTP["5. CivicOltpStore: SQLite WAL (+ Litestream) ou PostgreSQL (feature postgres)<br/>Sinais · RACI anti-captura · territory_stoch_snapshots (<20ms)"]
        CUST["6. Custódia L24 & Federação: redb (capiba_custody.redb)<br/>FROST t-of-n · Selos Anti-Retaliação · CRDT · RehabLattice"]
    end

    subgraph EDGE["Cliente Zero-Trust & IA Conectada"]
        PWA["PWA Mobile-First + IndexedDB (Kingman DTN)<br/>capiba_wasm.wasm (ABI v1) · PMTiles Range (HTTP 206)"]
        LLM["LlmProvider (llm.rs) + Harness (stochology-v1)<br/>Citações verificáveis + receipt_sha256"]
    end

    GOLD -- "Materialização atômica (snapshots + CSR)" --> OLTP
    GOLD -- "PMTiles estático" --> PWA
    OLTP -- "CDC append-only público (zero PII)" --> SILVER
    CUST -- "Âncoras Merkle PQC (ed25519+ml-dsa-65)" --> BRONZE
    OLTP <--> PWA
    LANCE -- "Hits ou NoGroundedEvidence (FdeState::Neither)" --> LLM
    GOLD -. "Parquet/Iceberg abertos (Fork Pacífico)" .-> PWA
```

### Perfis de Implantação
- **Perfil A — Nó Comunitário / Observatório / Sindicato**: Bronze em disco local/S3 + Iceberg/Parquet/Vetorial Híbrido embutidos no binário Rust (zero JVM, zero daemon externo) + `SqliteCivicStore` (WAL + Litestream) + `redb` + `PMTiles`.
- **Perfil B — Nó Nacional Federado**: Bronze em **Garage** (object storage S3 em Rust) + Iceberg/Parquet/PMTiles + `PostgresCivicStore` (MVCC multi-writer + `CivicSqlDb` no ETL/sync) ou SQLite WAL com réplicas + `redb` federado com FROST `t-of-n`.

---

## 3. Contrato das Camadas Especializadas

### 3.1 Prata & Ouro (Catálogo Iceberg JSONL + Apache Arrow / Parquet)
- **Formato**: Parquet v2 com compressão Zstd, *hidden partitioning* `(uf, valid_year)` e evolução de schema ACID no catálogo Iceberg.
- **Tabelas Canônicas**:
  - `silver_official_indicators`: `(value_i64, codd_tag_u8)` para IDEB, SIM, Censo 2022, Saneamento, Alfabetização + `source_payload_sha256`.
  - `silver_budget_loa_siconfi`: dotação/empenhado/liquidado/pago em centavos (`i64`) + `codd_tag_u8` (`ex_ante` de `governance::Bitemporal`).
  - `silver_contracts_pncp`: contratos/aditivos/pagos em centavos + `contractor_cnpj` + `loa_domain_code` (`kairos`).
  - `silver_qsa_relations`: sócios e quadros societários filtrados aos CNPJs contratados/OSCs/emendas.
  - `silver_civic_events_public`: sinais pós-`SanitizedSummary`, corroborações agregadas, respostas oficiais e vistorias `S3*` (`ex_post`).
  - `silver_territories_geo` *(GeoParquet)*: malhas IBGE (5.571 municípios, 17.576 bairros, ~450k setores) ordenadas por curva de Hilbert com `bbox` em micrograus inteiros.
  - `gold_territory_stoch_snapshots`: saída determinística das UDFs Pure-TCB (`level1_packed_byte`, `s_epi/s_vital/s_gov`, `v_struct/v_op`, `meng_bias`, `deff_total`, `LPA2v`, `theta_basin`, `ruin_step`).
  - `gold_regional_rollups` *(Parquet particionado em `mesh={mesh_id}/valid_year={year}/part.parquet`)*: saída particionada da Fase 2 (`GoldRegionalRollup`, sem depender de `latest.json` monolítico), preservando o `LakehouseForkManifest` e isolando contratos/métricas de consórcios públicos em `territory_scope = 'consortium'` (interestaduais em `uf = 'BR'`).
  - `historical_ibge_1989_2017` *(equivalência estática `IBGE 1989 -> 2017`, 100% fora do OLTP)*: ponte determinística implementada em [historical_ibge.rs](../crates/capiba-lakehouse/src/iceberg/historical_ibge.rs) (`IbgeHistoricalBridgeTable`, `is_exact_1989_to_2017_partition`, `continuity_break_year = Some(2017)`), mantendo vínculo binário `1` sobre `ibge7` sem rateio fracionário por área e aplicando `CoddStatusTag::NotAskable` para anos pré-emancipação via `is_pre_emancipation_for_ibge`.

### 3.2 Geoespacial (`GeoParquet`, `PMTiles` & Camadas Vetoriais Ponto-em-Polígono)
- Validação de ponto cidadão em memória (`RawDeviceCoords` em micrograus) sem nunca persistir lat/lon.
- Compilação pela camada Ouro de `capiba_br_territories.pmtiles` servido via `GET /api/tiles/br.pmtiles` (`HTTP 206 Range Requests`), eliminando servidor GIS e reduzindo consumo móvel em 4G.
- **Camadas Contextuais Classe (ii) ([contextual_layers.rs](../crates/capiba-lakehouse/src/contextual_layers.rs))**: motor `point-in-polygon` puro-Rust (`i64`/`i128` ray-casting + pré-filtro bbox) em `geo/contextual_layers/` para `WatershedBasin`, `Biome`, `ConservationUnit`, `IndigenousLand` e `ConcessionArea` sobre pontos reais de CNES, INEP, SUAS, barragens ANA-SNISB e unidades SENAPPEN, produzindo exclusivamente contagens exatas (`COUNT`) com invariante explícito `area_proration_prohibited = true`.

### 3.3 Grafo Societário Determinístico (`CSR` em Rust Puro)
- Construído deterministicamente a partir de `silver_graph_nodes` e `silver_graph_edges` (`offsets: Vec<u32>`, `neighbors: Vec<u32>`, `edge_kind: Vec<u8>`, `edge_weight_cents: Vec<i64>`).
- **Tipagem epistêmica obrigatória (`FiscalEdgeKind`)**: cada aresta carrega classe epistêmica estrita — apenas `DeterministicKey` (incluindo a trilha `Mandate -> CODEVASF/DNOCS/DNIT -> Contract -> contract_target_territories` com `ibge7`/CNPJ explícito) é autorizada a somar `weight_cents` em fluxos causais; `FungiblePool` (LOA/FPM/FUNDEB/FNS) e `OpaqueGap` (Emenda Pix sem plano) jamais somam ou disparam alerta causal; `StructuralAffiliation` (`cnpj_root_8`, QSA e coincidências nominais TSE) confina homonímia a `internal_homonymy_lead`.
- Resolve travessias de 1–4 saltos em `< 1 ms` em RAM (ou `mmap` read-only) para anéis de sócios compartilhados, rotas Emenda → Contratada → Sócio e **sobreposição regional multientidade** (`analyze_regional_overlap` → `RegionalOverlapReport`, servido em `GET /api/lakehouse/graph/regional-overlap`).
- As tabelas Parquet de nós/arestas permanecem abertas para consumo externo em DuckDB ou Kùzu.

### 3.4 Vetorial Híbrido + LLM Conectada (`LocalHybridVectorStore` / `ParquetVectorStore` + `EmbeddingPort`)
Para acoplar LLMs ([llm.rs](../crates/capiba-api/src/llm.rs)) e busca semântica ao harness estocológico ([harness/](../crates/capiba-api/src/harness/mod.rs)) sem comprometer a TCB:

1. **Engine Atual**: `LocalHybridVectorStore` + `ParquetVectorStore` sobre Apache Arrow/Parquet (busca híbrida vetorial + lexical via `spawn_blocking` em `routes/search.rs` e `ParquetVectorStore` com filtro multi-região por `territory_id`/`territory_ids`/`policy_domain_code`/`valid_year`/`source_ref_prefix`, resolvido estritamente em modo unimesh via `territory_closure` no Harness de IA e indexando extratos sanitizados de gazetas do `Querido Diário` sob prefixo `qd:` em `PublicDocuments`, portátil em *Fork Pacífico*; evolução futura opcional para formato `.lance` nativo).
2. **Travas Estocológicas & Anti-Circularidade**:
   - **Zero PII**: ingestão vetorial aceita somente `SanitizedVectorChunk` (derivado de `SanitizedSummary` ou textos públicos oficiais).
   - **Anti-Colapso de Codd (Zero Top-K Forçado)**: abaixo do limiar calibrado de relevância, retorna `HybridRetrievalOutcome::NoGroundedEvidence { codd_status: ApplicableUnknown }`, alimentando `FdeState::Neither` e `archive_gaps`.
   - **Stevens `Ordinal` + Barreira TCB**: similaridade vetorial (`f32`) define apenas ordem ordinal de recuperação (`rank_ordinal`), nunca entra no Piso de Leontief (`INT64` ppm) nem em `core::step`/`core::accept`.
   - **Allowlist Positiva Anti-Circularidade (`ResponsesAndS3Star`)**: `vector.rs` rejeita no *upsert* qualquer chunk de `vec_responses_and_s3star` sem prefixo auditado (`s3:`, `s3star:`, `equiv:`, `omission:`, `resolution_confirmed:`, `contest_delta_zero:`) ou com proveniência `EvidenceProvenanceClass::UnverifiedLead`, impedindo que respostas oficiais não verificadas retroalimentem o índice.
   - **Anti-Álibi Pareado (`harness/filter.rs`)**: conflitos paraconsistentes em `ResponsesAndS3Star` só promovem para `FdeState::Both` por pareamento estrito de `(territory_id, policy_domain_code | ref_id)`, impedindo contaminação cruzada ou invalidação global entre domínios de política pública.
   - **Herança Estrita de Proveniência `prov:1`**: consultas puramente municipais carimbam `prov:1|local:...|frost:...` apenas a partir de fontes nucleares municipais (`territory_indicators`, `budget_execution_loa`) ou quando há comparação regional explícita contra nó analítico (`ibge_macro_5`), nunca herdando `prov:1` de malhas transversais (`sus_cir`, `munic_consortia`).
   - **Versionamento `EmbeddingSpec`**: cada índice é selado pelo hash de `(provider_id, model_id, dims, normalized_l2)`; o `receipt_sha256` do harness carimba `(iceberg_snapshot_id, lance_version, embedding_spec_sha256, chunk_sha256[])`.
3. **5 Coleções Canônicas**: `vec_sanitized_signals` (deduplicação semântica + estimativa de $\rho_{\text{cl}}$ para DEFF), `vec_pncp_contracts` (ligação relato ↔ contrato + fracionamento), `vec_responses_and_s3star` (detecção de respostas copia-e-cola / `FdeState::Both`), `vec_public_documents` (diários oficiais, editais, TACs, acórdãos TCE/TCU) e `vec_legal_loa_corpus` (Portaria MOG 42/1999, Lei 14.133, ECA).

---

## 4. Especificação dos Traits de Armazenamento (Rust 2024, `#![forbid(unsafe_code)]`)

### 4.1 Portas OLTP & Identidade (`crates/capiba-store/src/ports.rs`)

```rust
#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use crate::error::StoreResult;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OltpBackendKind {
    SqliteWal,
    PostgresMvcc,
}

#[derive(Clone, Debug)]
pub struct TerritoryStochSnapshot {
    pub territory_id: String,
    pub iceberg_snapshot_id: i64,
    pub valid_year: i32,
    pub computed_at_rfc3339: String,
    pub level1_packed_byte: u8,
    pub s_epi_ppm: Option<i64>,
    pub s_epi_codd: u8,
    pub s_vital_ppm: Option<i64>,
    pub s_vital_codd: u8,
    pub s_gov_ppm: Option<i64>,
    pub s_gov_codd: u8,
    pub v_struct_ppm: Option<i64>,
    pub v_struct_codd: u8,
    pub v_op_ppm: Option<i64>,
    pub v_op_codd: u8,
    pub theta_basin_ppm: Option<i64>,
    pub trajectory_absorbed: bool,
    pub ruin_step: Option<u32>,
    pub lpa_mu_ppm: i64,
    pub lpa_lambda_ppm: i64,
    pub inputs_sha256_hex: String,
}

pub trait TerritoryStorePort: Send + Sync {
    fn get_territory_dossier<'a>(&'a self, territory_id: &'a str)
        -> BoxFuture<'a, StoreResult<TerritoryDossierOut>>;
    fn get_provenance<'a>(&'a self, territory_id: &'a str)
        -> BoxFuture<'a, StoreResult<TerritoryProvenanceOut>>;
    fn upsert_stoch_snapshots_batch<'a>(&'a self, snapshots: &'a [TerritoryStochSnapshot])
        -> BoxFuture<'a, StoreResult<usize>>;
    fn list_ranked_snapshots<'a>(&'a self, query: &'a RankingCursorQuery)
        -> BoxFuture<'a, StoreResult<RankedSnapshotPage>>;
}

pub trait SignalStorePort: Send + Sync {
    fn submit_signal<'a>(&'a self, input: SubmitSignalInput)
        -> BoxFuture<'a, StoreResult<SignalCreatedOut>>;
    fn corroborate_signal<'a>(&'a self, signal_id: &'a str, actor_pseudo: &'a str)
        -> BoxFuture<'a, StoreResult<SignalCorroborationOut>>;
    fn record_authority_response<'a>(&'a self, input: AuthorityResponseInput)
        -> BoxFuture<'a, StoreResult<SignalLifecycleOut>>;
    fn contest_or_confirm<'a>(&'a self, input: CommunityVerdictInput)
        -> BoxFuture<'a, StoreResult<SignalLifecycleOut>>;
    fn build_verifiable_dossier<'a>(&'a self, signal_id: &'a str)
        -> BoxFuture<'a, StoreResult<VerifiableDossierOut>>;
}

pub trait CapitalStorePort: Send + Sync {
    fn list_contracts_with_audit<'a>(&'a self, filter: &'a CapitalFilter)
        -> BoxFuture<'a, StoreResult<Vec<ContractAuditOut>>>;
    fn get_silent_high_value_queue<'a>(&'a self, territory_id: Option<&'a str>)
        -> BoxFuture<'a, StoreResult<Vec<SilentContractItemOut>>>;
    fn record_s3star_audit<'a>(&'a self, input: RecordFieldAuditInput)
        -> BoxFuture<'a, StoreResult<FieldAuditOut>>;
    fn list_equivocation_certificates<'a>(&'a self, scope: Option<&'a str>)
        -> BoxFuture<'a, StoreResult<Vec<EquivocationCertificateOut>>>;
}

pub trait LedgerStorePort: Send + Sync {
    fn verify_incremental_from_checkpoint<'a>(&'a self)
        -> BoxFuture<'a, StoreResult<LedgerVerifyOut>>;
    fn verify_full_chain<'a>(&'a self)
        -> BoxFuture<'a, StoreResult<LedgerVerifyOut>>;
    fn get_checkpoint_proof<'a>(&'a self, checkpoint_id: &'a str)
        -> BoxFuture<'a, StoreResult<CheckpointProofBundle>>;
}

pub trait RehabGovernancePort: Send + Sync {
    fn get_osc_rehab_state<'a>(&'a self, org_id: &'a str)
        -> BoxFuture<'a, StoreResult<OscRehabStateOut>>;
    fn record_rehab_vote<'a>(&'a self, input: OscRehabVoteInput)
        -> BoxFuture<'a, StoreResult<OscRehabStateOut>>;
}

pub trait CivicOltpStore:
    TerritoryStorePort
    + SignalStorePort
    + CapitalStorePort
    + LedgerStorePort
    + RehabGovernancePort
    + Send
    + Sync
{
    fn backend_kind(&self) -> OltpBackendKind;
    fn health_check<'a>(&'a self) -> BoxFuture<'a, StoreResult<OltpHealthOut>>;
    fn export_public_cdc_since<'a>(&'a self, last_exported_seq: i64, limit: usize)
        -> BoxFuture<'a, StoreResult<PublicCdcBatch>>;
}

/// Cofre de Identidade LGPD: disjunto de `CivicOltpStore` e sem exportação para o Lakehouse.
pub trait IdentityVaultStore: Send + Sync {
    fn register_citizen<'a>(&'a self, input: RegisterCitizenInput)
        -> BoxFuture<'a, StoreResult<CitizenSessionOut>>;
    fn authenticate_token<'a>(&'a self, token_hash_hex: &'a str)
        -> BoxFuture<'a, StoreResult<Option<CitizenAccount>>>;
    fn check_territory_eligibility<'a>(&'a self, account_id: &'a str, territory_id: &'a str)
        -> BoxFuture<'a, StoreResult<EligibilityOutcome>>;
    fn increment_blind_territorial_pass<'a>(&'a self, account_id: &'a str, epoch_day: i64)
        -> BoxFuture<'a, StoreResult<u32>>;
}
```

> Ambos os adaptadores (`SqliteCivicStore` e `PostgresCivicStore`, sob `features = ["sqlite"]` e `["postgres"]`) compartilham a mesma `StoreConformanceSuite` no CI garantindo triggers append-only, anti-remoção RACI, semântica Codd e paginação completa sem truncamento.

### 4.2 Portas do Lakehouse & Vetorização (`crates/capiba-lakehouse/src/{bronze.rs, iceberg/mod.rs, geo.rs, graph/mod.rs, vector.rs}`)

```rust
#![forbid(unsafe_code)]

pub trait BronzeCasPort: Send + Sync {
    fn put_immutable<'a>(&'a self, axis: &'a str, source_code: &'a str, bytes: &'a [u8])
        -> BoxFuture<'a, LakehouseResult<BronzeObjectRef>>;
    fn get_verified<'a>(&'a self, sha256_hex: &'a str)
        -> BoxFuture<'a, LakehouseResult<Vec<u8>>>;
}

pub trait IcebergLakehousePort: Send + Sync {
    fn append_silver_batch<'a>(
        &'a self,
        table: SilverTable,
        batch: arrow::record_batch::RecordBatch,
        provenance_sha256: &'a str,
    ) -> BoxFuture<'a, LakehouseResult<IcebergCommitReceipt>>;
    fn compute_gold_snapshots<'a>(&'a self, as_of_snapshot_id: Option<i64>, uf_filter: Option<&'a str>)
        -> BoxFuture<'a, LakehouseResult<Vec<TerritoryStochSnapshot>>>;
    fn load_territory_trajectory<'a>(&'a self, territory_id: &'a str, from_year: i32, to_year: i32)
        -> BoxFuture<'a, LakehouseResult<Vec<TrajectoryPoint>>>;
    fn build_fork_manifest<'a>(&'a self)
        -> BoxFuture<'a, LakehouseResult<LakehouseForkManifest>>;
}

pub trait GeoLakehousePort: Send + Sync {
    fn resolve_microdeg_in_memory(&self, lat_microdeg: i64, lon_microdeg: i64)
        -> LakehouseResult<Option<ResolvedGeoUnit>>;
    fn build_pmtiles_archive<'a>(&'a self, iceberg_snapshot_id: i64)
        -> BoxFuture<'a, LakehouseResult<PmtilesArtifactMeta>>;
    fn read_pmtiles_range<'a>(&'a self, start: u64, end_inclusive: u64)
        -> BoxFuture<'a, LakehouseResult<Vec<u8>>>;
}

pub trait CivicGraphPort: Send + Sync {
    fn rebuild_from_iceberg<'a>(&'a self, snapshot_id: i64)
        -> BoxFuture<'a, LakehouseResult<GraphBuildStats>>;
    fn analyze_entity_neighborhood(&self, entity_key: &GraphEntityKey, max_hops: u8)
        -> LakehouseResult<GraphRiskReport>;
}

pub trait EmbeddingPort: Send + Sync {
    fn spec(&self) -> &EmbeddingSpec;
    fn embed_batch<'a>(&'a self, texts: &'a [&'a str])
        -> BoxFuture<'a, LakehouseResult<Vec<Vec<f32>>>>;
}

pub trait HybridVectorLakehousePort: Send + Sync {
    fn upsert_chunks<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        chunks: &'a [SanitizedVectorChunk],
        vectors: &'a [Vec<f32>],
    ) -> BoxFuture<'a, LakehouseResult<u64>>;
    fn hybrid_search<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        query_text: &'a str,
        query_vector: &'a [f32],
        filter: &'a VectorScopeFilter,
        top_k: u16,
    ) -> BoxFuture<'a, LakehouseResult<HybridRetrievalOutcome>>;
    fn find_semantic_neighbors<'a>(
        &'a self,
        collection: VectorCollection,
        spec: &'a EmbeddingSpec,
        query_vector: &'a [f32],
        territory_id: &'a str,
        top_k: u16,
    ) -> BoxFuture<'a, LakehouseResult<HybridRetrievalOutcome>>;
}
```

---

## 5. Status de Implementação & Evoluções Futuras

| Fase | Escopo | Status Atual no Repositório |
| :--- | :--- | :--- |
| **Fase 1 — Integridade Estocológica & Codd (P0)** | `Chao2`, sinal de Meng, `Level1Cue` (`<= 10 bits/s`), semântica Codd em LOA e Eixo B, `civic_stoch`, `ScaleKind::Ordinal`, **Decisão 2-A** e tabela `territory_stoch_snapshots`. | **Implementada** (`capiba-stoch`, `capiba-core`, `sql/schema.sql`, `reputation_repo.rs`). |
| **Fase 2 — Traits OLTP & Escala SQL** | `CivicOltpStore` + `IdentityVaultStore` + `CivicSqlDb` + `SqliteCivicStore` + `PostgresCivicStore` + `StoreConformanceSuite` + paridade completa no ETL (`--postgres-url`), S2 `sync.rs`, `scheduler.rs` e `CsrCivicGraph` (zero `run_db` nas rotas). | **Implementada** (`capiba-store/src/{ports,sql_db,sqlite_adapter,postgres_adapter,conformance}.rs`, `capiba-etl`, `capiba-api`). |
| **Fase 3 — `capiba-lakehouse` & Pipeline Real** | `BronzeCasPort` (`LocalFs` + `s3-object-store`), tabelas Prata/Ouro Arrow + Parquet zero-float (`iceberg_parquet.rs`, `gold_regional_rollups` particionado e isolamento `consortium`), `PMTiles v3` (`HTTP 206`), grafo `CSR` epistêmico em RAM (`FiscalEdgeKind` + `analyze_regional_overlap`) e índice vetorial híbrido (`ParquetVectorStore` com `spawn_blocking`, allowlist positiva `ResponsesAndS3Star`, anti-álibi pareado em `harness/filter.rs` e herança estrita `prov:1`) acoplado ao `harness/` e ao ETL (`capiba-etl --sync-lakehouse` + `scheduler.rs`). | **Implementada** (`capiba-lakehouse`, `capiba-etl/src/lakehouse_sync.rs`, `routes/lakehouse.rs`, `harness/filter.rs`). *Evolução futura opcional*: motor SQL DataFusion/Iceberg distribuído e formato nativo `.lance`. |
| **Fase 4 — WASM Zero-Trust, Mobile-First, Anti-Goodhart & Federação** | `capiba-wasm` (`web/wasm/capiba_wasm.wasm`, ABI v1), `/api/ledger/proof/{id}`, Tira Nível 1 (`<= 10 bits/s`), PWA mobile-first (`css/01..05`), `offline-queue.js` DTN, Diagnóstico Não-Comparativo Anti-Goodhart (`DEC-003`), Cofre Temporal Anti-Retaliação e Federação ativa `FROST`/`HyParView`/mTLS (`federation_client.rs`). | **Implementada** (`capiba-wasm`, `capiba-federation`, `capiba-api`, `web/`). |
