# Catálogo de Dados Oficiais e Auditoria do Lakehouse — Capiba

> **Status do Documento**: **Fase 2 + Onda 1 + Onda 2A/3A-ETL + Partes II–IV ETL + Cap. 45–46 ETL + Onda 5A + Onda 5B-1 + Onda 6A + Onda 5B-2/6B-1 + Onda 5B-2/6B-2 ETL Concluídas — Catálogo Consolidado** (`2026-12-07`). As Seções 1–5 preservam o retrato auditado do **Baseline Pré-ETL**, as Seções 6–9 consolidam a **Fase 2 / Ondas A–C**, e a **Seção 10** documenta a **Onda 1** (Seções 10.1–10.3), as **Ondas 2A+3A-ETL** (Seção 10.4), o **Saneamento Partes II–IV ETL & Expansões** (Seção 10.5), a **Remediação Cap. 45–46 ETL (`DEC-082`, `DEC-086`)** (Seção 10.6), a **Onda 5A ETL** (Seção 10.7), a **Onda 5B-1 ETL** (Seção 10.8), a **Onda 6A ETL** (Seção 10.9), a **Onda 5B-2 + Onda 6B-1 ETL** (Seção 10.10) e a **Onda 5B-2 + Onda 6B-2 ETL — ANEEL `DEC/FEC`, MTE Lista Suja Zero-PII, INEP `TDI/tx_rend/IED` & OpenDataSUS `SRAG` Bitemporal** (Seção 10.11, `v14.parquet`) sobre `data/capiba_brasil.db` (`PRAGMA integrity_check = ok`).  
> **Commits de Referência da Evolução**: `7702b76` (5 fontes Fase 2 + Lakehouse enriquecido) · `3ce112d` (Onda A: Higiene `dedupe-indicators`, 6 Regras Estocológicas em 5 tabelas de `sql/schema.sql`, CNES Bulk, CEAF, RFB QSA Bulk, SICONFI RREO/RGF, TSE `accounts`) · `f8b5235` (Ondas B/C: `--sync-cnes-bulk`, `--sync-qsa-bulk`, Registro Civil `2609`/`2684`, Point-in-Polygon `facility_geo`, TCE-PE, TCE-SP e ANATEL) · `dc7d531` (Wave 1C: Lakehouse multi-ano, bitemporal e `gold_diagnostics`) · `4ed46ce` & `e860ed0` (Onda 1: conectores fiscais, antifraude, TCEs RS/CE/BA, SICONFI `extrato_entregas`, cívicos, ambientais, institucionais e CKAN federado) · `7e0bf71` & `b697893` (**Onda 2A-ETL** `DEC-046` & **Onda 3A-ETL** `DEC-055/056/058`: aritmética `i128`/guardas `x10000`, CAPAG Datalake, TCE-RS `315.328` mapeados + `br-rs`, PGFN `2026-Q3` + dedup principal/corresponsável, INEP matrículas, `sinasc_nascidos_vivos`/`sim_obitos_infantis`, ANATEL sombra digital e `--link-contract-facilities`) · `c109aa5`, `0fbd035`, `1651954` & `72af0d5` (**Partes II–IV ETL** `DEC-050/054/062/066/070/074/078`: saneamento multi-eixo, histórico CGU Emendas `2014–2026`, Fala.BR censura/abertas, S2iD `pre_real_nominal`/óbitos/COBRADE, ISP-RJ `*_ytd` e IPCA SIDRA `1737`) · `4d3dd97` & `4dbd425` (**Cap. 45–46 ETL** `DEC-082`, `DEC-086`: IBGE MUNIC/SALIC/S2iD, CNES `rlEstabComplementar` leitos SUS/UTI, SUAS paginação/truncamento, quantis contratuais por ano com quórum `n >= 5`, INPE pico mensal e Registro Civil × SINASC cobertura vital) · `fe4accf` & `03864e0` (**Onda 5A ETL — Caps. 47–50 & Parte V Fase 5A**: remediação em 20 módulos `capiba-etl`) · `efc95f5`, `b530585`, `db7a151` & `4410f8a` (**Onda 5B-1 ETL — Parte V Fase 5B**: CAPAG ICF ordinal, SICONFI `RREO-07`/`RGF-05`, Fala.BR e-SIC LAI streaming Zero-PII, Querido Diário `/gazettes` Bronze CAS, IBGE Biomas Municipais 2024 e InfoDengue Fiocruz) · `484df7d` (**Onda 6A ETL — Parte VI Fase 6A**: 8 fixes `[P1]` dos Guards `T1`–`T7`, parser vivo `DCA-Anexo I-AB` e desbloqueio `NO_PROXY=cdn.tse.jus.br` para Eixo D) · `dea1247` (**Onda 5B-2 + Onda 6B-1 ETL**: STN `CAUC`, ANA `SNISB`, subfunções SICONFI `RREO-02`, conselhos MUNIC `2023/2024` e TSE `2024` Nacional nas 27 UFs) · `a2ee5dd` (**Onda 5B-2 + Onda 6B-2 ETL**: ANEEL `DEC/FEC`, MTE Lista Suja Zero-PII, INEP `TDI/tx_rend/IED` via CA RNP estrito e OpenDataSUS `SRAG` Bitemporal por Residência).  
> **Política Inviolável**: **Zero Dado Sintético em Produção** — toda lacuna é explicitamente classificada em `territory_data_provenance` (`ingested`, `entity_omission_verified`, `connector_pending`, `source_unavailable`, `measured_zero`, `inapplicable`), sem estimativas nem grades artificiais.

---

## Sumário Executivo do Baseline (Fase 1)

| Dimensão Auditada | Valor no Baseline | Observação Principal |
| :--- | ---: | :--- |
| **Tabelas no Schema Público (`sql/schema.sql`)** | **37** | **19** povoadas no baseline; **18** com `0` registros (sinais/atestados/federação/snapshots ainda não populados). |
| **Municípios no Catálogo IBGE (`territories` / `municipalities_catalog`)** | **5.571** | Inclui `Boa Esperança do Norte (MT)` (`br-mt-boa-esperanca-do-norte`, IBGE `5101837`), emancipado após o Censo 2022 (`5.570` possuem séries Censo 2022 / PIB 2021). |
| **Territórios Totais (`territories`)** | **44.160** | `1` país + `27` UFs + `5.571` municípios + `864` RPAs/distritos + `19.495` bairros + `18.202` setores censitários. |
| **Municípios Ativos (`authority_units` via `authority_territories`)** | **319** | `318` ativados com 21 fontes mapeadas em `territory_data_provenance` + `1` (`br-pe-recife`, `2611606`) com 13 fontes mapeadas (sem `ibge_censo2022_pop` na proveniência). |
| **Registros de Proveniência (`territory_data_provenance`)** | **34.481** | Cobre `5.598` territórios distintos (`5.570` municípios + `27` UFs + `1` país `br`). |
| **Indicadores Oficiais (`territory_indicators`)** | **74.080** | Cobertura nacional (`5.570` municípios) para população, domicílios, alfabetização, PIB 2021, renda 10295 (`5.570`) e saneamento (`5.545`), mais `17.395` bairros. |
| **Equipamentos Públicos & OSCs (`public_facilities`)** | **21.875** | Concentração em PE (`178` municípios) e `43` cidades ativadas online; `314` municípios ativos ainda com `connector_pending` para INEP, SUAS e OSCs. |
| **Contratos Públicos (`public_contracts`) & QSA** | **45** / **12** | Apenas `Olinda (PE)` com contratos PNCP ingeridos (`45`) e QSA (`12` sócios em `5` CNPJs); `317` municípios ativos com `pncp_contracts = source_unavailable`. |
| **Emendas Parlamentares (`parliamentary_amendments`)** | **763** | `40` municípios `ingested` (`2023–2026`), `3` `measured_zero`, `275` `source_unavailable` (lote ativado em modo offline). |
| **Mandatos Políticos (`mandates`) & Votação (`mandate_territory_votes`)** | **968** / **0** | `648` Deputados Federais (`camara`), `81` Senadores (`senado`) e `239` autores de emendas; **0** mandatos municipais/estaduais TSE e **0** votos nominais por território. |
| **Lakehouse 5 Camadas (`data/lakehouse/`)** | **Não materializado** | Diretório inexistente no baseline; código implementado em `crates/capiba-lakehouse` + `crates/capiba-etl/src/lakehouse_sync.rs` aguardando `--sync-lakehouse`. |
| **Caches Locais (`data/`)** | **~1,52 GB** | `data/raw/` (`1,5 GB`), `data/static/` (`14 MB`, `1.024` GeoJSONs municipais + `27` estaduais), `data/hero-cache/` (`1,6 MB`), `data/geojson-cache/` (`312 KB`), `data/wiki-cache/` (`63 KB`). |

---

## 1. Auditoria Completa do Schema SQL (`sql/schema.sql` e `data/capiba_brasil.db`)

O banco público cívico `data/capiba_brasil.db` implementa **54 tabelas** em `sql/schema.sql` (com paridade estrita em `sql/schema_postgres.sql`, incluindo os 37 núcleos originais + 8 tabelas P0 + **6 tabelas da Fase 2** via migração `0004`: `authority_jurisdiction_meshes`, `fiscal_flow_edges`, `regulated_concessions`, `municipality_concessions`, `contract_target_territories` e `territory_flows`, além de `frost_consumed_nonces`, `frost_pending_nonces` e `merkle_anchors_log` e **23 triggers** no SQLite e **21** no PostgreSQL com proteção append-only, RACI `BEFORE INSERT`/`BEFORE UPDATE OF territory_id` e anti-ciclo `depth >= 2`), organizadas abaixo por domínio funcional, com contagem no baseline de referência, granularidade, chave primária e chaves de junção.

### 1.1 Núcleo Territorial, Autoridades e Matriz 3D/RACI

| # | Tabela | Registros (Baseline) | Granularidade | Chave Primária | Chaves Estrangeiras / Junção |
| :-: | :--- | ---: | :--- | :--- | :--- |
| 1 | `territories` | **44.160** | 1 linha por unidade territorial (`country`, `state`, `municipality`, `rpa_or_district`, `neighborhood`, `census_tract`) | `id` (`TEXT`) | `parent_id -> territories(id)`; indexado por `ibge_code` e `level` |
| 2 | `municipalities_catalog` | **5.571** | 1 linha por município brasileiro oficial (IBGE) | `ibge_code` (`TEXT`) | Junta com `territories.ibge_code` (sem FK formal) |
| 3 | `policy_domains` | **10** | 1 linha por macrocampo de política pública (Portaria MOG 42/1999) | `code` (`TEXT`) | Referenciada por `public_facilities`, `algedonic_signals`, `public_contracts`, `budget_execution_loa`, `parliamentary_amendments`, `competence_routing_rules` |
| 4 | `authority_units` | **6.881** | 1 linha por órgão/unidade institucional (3 Poderes + MP + DP + Controle + Conselhos) | `id` (`TEXT`) | `parent_unit_id -> authority_units(id)`, `escalation_target_id -> authority_units(id)` |
| 5 | `authority_territories` | **6.881** | Relação N:N autoridade × território de abrangência | `(authority_unit_id, territory_id)` | `authority_unit_id -> authority_units(id)`, `territory_id -> territories(id)` |
| 6 | `competence_routing_rules` | **3.160** | Regra da Matriz 3D (`policy_domain × demand_nature × federative_sphere × activation_stage`) | `id` (`TEXT`) | `policy_domain_code -> policy_domains(code)`, `authority_unit_id -> authority_units(id)` |

**Detalhamento de `territories` por `level`:**
- `country`: `1` (`br`)
- `state`: `27` (26 estados + DF)
- `municipality`: `5.571`
- `rpa_or_district`: `864` (em `190` territórios-pai)
- `neighborhood`: `19.495` (em `910` territórios-pai)
- `census_tract`: `18.202` (em `60` territórios-pai)

**Detalhamento dos `10` macrocampos em `policy_domains`:**
`assistencia_social` (LOA `08`, piloto), `cultura_esporte_lazer` (`13`, piloto), `educacao` (`12`, piloto), `infancia_juventude` (`14`, piloto), `saude` (`10`, piloto), `infraestrutura_saneamento_habitacao` (`17`), `meio_ambiente_defesa_civil` (`18`), `mobilidade_transporte` (`26`), `orcamento_integridade_administracao` (`04`), `seguranca_ordem_publica` (`06`).

### 1.2 Representação Política, Indicadores e Equipamentos

| # | Tabela | Registros (Baseline) | Granularidade | Chave Primária | Chaves Estrangeiras / Junção |
| :-: | :--- | ---: | :--- | :--- | :--- |
| 7 | `mandates` | **968** | 1 linha por mandato/parlamentar (`648` Dep. Federais, `81` Senadores, `239` autores TransfereGov) | `id` (`TEXT`) | `authority_unit_id -> authority_units(id)`, `legislative_house_id -> authority_units(id)` |
| 8 | `mandate_territory_votes` | **0** | Votação nominal por mandato × território × ano eleitoral (TSE) | `(mandate_id, territory_id, election_year)` | `mandate_id -> mandates(id)`, `territory_id -> territories(id)` |
| 9 | `territory_indicators` | **74.080** | Indicador oficial em inteiro escalado (`metric_value_x10000`) por território × métrica × ano × fonte | `id` (`INTEGER`) | `territory_id -> territories(id)`; `UNIQUE(territory_id, metric_key, reference_year, source_name)` |
| 10 | `public_facilities` | **21.875** | Equipamento público ou OSC real com `managing_sphere` e `facility_type` | `id` (`TEXT`) | `territory_id -> territories(id)`, `policy_domain_code -> policy_domains(code)`, `managing_authority_id -> authority_units(id)` |
| 11 | `territory_data_provenance` | **34.481** | Rastro de auditoria por território × `source_code` nos 6 eixos (`A–F`) | `(territory_id, source_code)` | `territory_id -> territories(id)` |

**Distribuição de `public_facilities` por `facility_type` (Baseline):**
`osc` (`13.312`: 13.306 IPEA oficial + 6 legado), `school` (`5.325`: 4.227 municipal + 1.060 estadual + 26 federal + 12 Dados Abertos Recife/SEE-PE), `hospital_or_upa` (`867`: 615 mun. + 249 est. + 3 SES-PE), `ubs` (`895`: 858 mun. + 31 est. + 6 Recife), `daycare` (`535`: 528 mun. + 1 est. + 6 Recife), `cras` (`361`: 355 mun. + 6 Recife), `caps` (`352`: 308 mun. + 42 est. + 2 Recife), `creas` (`198`: 194 mun. + 4 Recife), `other` (`13` MDS/SUAS), `ct_headquarters` (`8` Recife/COMDICA), `cultural_space` (`7` Recife), `sports_space` (`2` Recife). Cobertura geográfica: `15.477` vinculados diretamente a `municipality` e `6.398` a `neighborhood`.

### 1.3 Participação Comunitária, Sinais Algedônicos e Sistema 3\*

| # | Tabela | Registros (Baseline) | Granularidade | Chave Primária | Chaves Estrangeiras / Junção |
| :-: | :--- | ---: | :--- | :--- | :--- |
| 12 | `community_orgs` | **2.656** | Organizações populares / OSCs (`osc_mapa_ipea`, todas em `verification_status='pending'`) | `id` (`TEXT`) | `territory_id -> territories(id)` (`2.427` mun., `229` bairro) |
| 13 | `community_org_rehab_states` | **0** | Estado CRDT `RehabLattice` de quarentena/reabilitação de OSC | `org_id` (`TEXT`) | `org_id -> community_orgs(id)` |
| 14 | `algedonic_signals` | **0** | Sinais algedônicos coletivos (zero PII de menores — ECA/LGPD; inclui `embargo_status` e `protective_embargo_until` para embargo protetivo) | `id` (`TEXT`) | `territory_id -> territories(id)`, `facility_id -> public_facilities(id)`, `policy_domain_code -> policy_domains(code)`, `primary_authority_unit_id -> authority_units(id)` |
| 15 | `signal_authority_targets` | **0** | Alvos RACI por sinal e estágio (com triggers anti-captura `trg_no_delete/update_legal_authority_target`) | `id` (`TEXT`) | `signal_id -> algedonic_signals(id)`, `authority_unit_id -> authority_units(id)`, `mandate_id -> mandates(id)`, `added_by_org_id -> community_orgs(id)` |
| 16 | `signal_corroborations` | **0** | Corroborações cidadãs (`me-too`) e de OSCs | `id` (`INTEGER`) | `signal_id -> algedonic_signals(id)`, `community_org_id -> community_orgs(id)` |
| 17 | `signal_community_attestations` | **0** | Atestações individuais Ed25519 para contestação ou confirmação | `id` (`TEXT`) | `signal_id -> algedonic_signals(id)` |
| 18 | `authority_events` | **0** | Eventos institucionais/campo (dossiê, despacho, resposta, contestação, escalonamento) | `id` (`TEXT`) | `signal_id -> algedonic_signals(id)`, `authority_unit_id -> authority_units(id)`, `community_org_id -> community_orgs(id)` |
| 19 | `field_audits_s3star` | **0** | Vistorias comunitárias proativas Sistema 3\* sobre contratos/equipamentos | `id` (`TEXT`) | `contract_id -> public_contracts(id)`, `facility_id -> public_facilities(id)`, `territory_id -> territories(id)`, `community_org_id -> community_orgs(id)` |
| 20 | `s3star_witness_attestations` | **0** | Testemunhos individuais incrementais Ed25519 de vistorias S3\* | `id` (`TEXT`) | `territory_id -> territories(id)`, `contract_id -> public_contracts(id)`, `facility_id -> public_facilities(id)` |

### 1.4 Dinheiro Público, Contratos, QSA e Emendas (Eixo A)

| # | Tabela | Registros (Baseline) | Granularidade | Chave Primária | Chaves Estrangeiras / Junção |
| :-: | :--- | ---: | :--- | :--- | :--- |
| 21 | `contractors` | **41** | Fornecedores / contratadas por CNPJ único (`38` `empresa_privada`, `1` `os_oscip`, `1` `consorcio`, `1` `cooperativa`, sendo `31` PNCP API, `6` RFB QSA, `4` Referência Piloto Recife) | `id` (`TEXT`) | `UNIQUE(cnpj)` |
| 22 | `contractor_partners_qsa` | **12** | Sócios do QSA/Receita Federal (`5` contratadas distintas, exercício `2026`, `partner_doc_hash` mascarado) | `id` (`INTEGER`) | `contractor_id -> contractors(id)`; `UNIQUE(contractor_id, partner_doc_hash, reference_year)` |
| 23 | `public_contracts` | **45** | Contratos públicos em centavos `i64` (todos `active`, `PNCP`, município `br-pe-olinda`, total inicial `R$ 7.375.947,00`) | `id` (`TEXT`) | `contractor_id -> contractors(id)`, `authority_unit_id -> authority_units(id)`, `territory_id -> territories(id)`, `policy_domain_code -> policy_domains(code)` |
| 24 | `contract_facilities` | **0** | Vínculo N:N entre contratos públicos e equipamentos atendidos | `(contract_id, facility_id)` | `contract_id -> public_contracts(id)`, `facility_id -> public_facilities(id)` |
| 25 | `budget_execution_loa` | **408** | Execução LOA por território × função/domínio × ano × fonte (`403` SICONFI 2023 em `42` municípios; `5` LOA Recife 2025 piloto) | `id` (`INTEGER`) | `territory_id -> territories(id)`, `authority_unit_id -> authority_units(id)`, `policy_domain_code -> policy_domains(code)` |
| 26 | `parliamentary_amendments` | **763** | Emendas parlamentares reais TransfereGov/MGI (`2023–2026`: `149` em 2023, `171` em 2024, `301` em 2025, `142` em 2026; `R$ 1.112.392.352,74` alocados no total) | `id` (`TEXT`) | `mandate_id -> mandates(id)`, `territory_id -> territories(id)`, `policy_domain_code -> policy_domains(code)`, `facility_id -> public_facilities(id)` |

### 1.5 Integridade Criptográfica, Estocologia, Notificações e Federação S2

| # | Tabela | Registros (Baseline) | Granularidade | Chave Primária | Chaves Estrangeiras / Junção |
| :-: | :--- | ---: | :--- | :--- | :--- |
| 27 | `audit_ledger` | **366** | Log append-only com hash-chain SHA-256 (`361` `municipality_activated`, `2` `etl_snapshot_loaded`, `2` `national_brazil_etl_loaded`, `1` `municipalities_population_batch_activated`; triggers anti-UPDATE/DELETE) | `seq` (`INTEGER`) | Referenciado logicamente por `entity_id` |
| 28 | `ledger_checkpoints` | **4** | Checkpoints Merkle PQC (`ed25519+ml-dsa-65`, cobrindo `seq 1..90`; append-only) | `id` (`INTEGER`) | Intervalo `seq_start..seq_end` sobre `audit_ledger(seq)` |
| 29 | `consumed_capabilities` | **0** | G-Set CRDT anti-replay para capacidades lineares | `capability_id` (`TEXT`) | — |
| 30 | `equivocation_certificates` | **0** | Provas paraconsistentes append-only de contradição alegação × campo | `id` (`TEXT`) | `territory_id` lógico (sem FK para preservar prova) |
| 31 | `temporal_vault_seals` | **0** | Recibos PQC do Cofre Temporal Anti-Retaliação (zero PII) | `id` (`TEXT`) | `territory_id -> territories(id)` |
| 32 | `algedonic_notifications` | **253** | Notificações permanentes append-only (`250` `data_update/info`, `3` `s3star_silence/pain`) | `id` (`INTEGER`) | `territory_id -> territories(id)` |
| 33 | `territory_stoch_snapshots` | **0** | Cache materializado 4D/estocológico por território (populado ao rodar `--sync-lakehouse` ou rotina de snapshot) | `territory_id` (`TEXT`) | `territory_id -> territories(id)` |
| 34 | `federation_peers` | **0** | Pares da federação HyParView + chaves públicas Ed25519 e fingerprint mTLS | `node_id` (`TEXT`) | — |
| 35 | `federation_outbox_events` | **0** | Fila de replicação S2 assinada pelo nó de origem | `seq` (`INTEGER`) | `event_id` único |
| 36 | `federation_peer_cursors` | **0** | Último `seq` aplicado por par | `peer_node_id` (`TEXT`) | — |
| 37 | `federation_applied_events` | **0** | Log idempotente de eventos S2 já aplicados | `event_id` (`TEXT`) | — |

### 1.6 Custódia, Migrações, Malhas Multiescala (Plano B) e Canal Seguro (`#38`–`#45`)

| # | Tabela | Papel Funcional | Chave Primária | Detalhes & Chaves Principais |
| :-: | :--- | :--- | :--- | :--- |
| 38 | `osc_rehab_vote_nullifiers` | Nulificadores anti-replay de votação CRDT em reabilitação de OSC | `(org_id, nullifier_hash)` | `org_id -> community_orgs(id)` |
| 39 | `custody_ledger_kv` | KV durável para trilha bitemporal espelhada em OLTP | `key` (`TEXT`) | — |
| 40 | `schema_migrations` | Controle idempotente de migrações SQL aplicadas (`0003_patch_p0_hardening`, etc.) | `version` (`TEXT`) | — |
| 41 | `territory_meshes` | Metadados das malhas DAG Plano B (`mesh_kind`, `vintage_year`, `is_exact_partition`) | `mesh_id` (`TEXT`) | Alimentada pelo snapshot oficial `data/static/ibge_regions_2017.json` (`5.571` municípios, `510` RGIs, `133` RGInts) |
| 42 | `territory_memberships` | Arestas diretas pai→filho da malha analítica (`parent_id = NULL` em `territories` para nós Plano B) | `(mesh_id, parent_territory_id, child_territory_id, valid_from)` | `mesh_id -> territory_meshes(mesh_id)`, `parent/child -> territories(id)` |
| 43 | `territory_closure` | Fecho transitivo do DAG limitado a `depth BETWEEN 0 AND 15` (guardado por trigger anti-ciclo) | `(mesh_id, ancestor_id, descendant_id)` | `mesh_id -> territory_meshes(mesh_id)`, `ancestor/descendant -> territories(id)` |
| 44 | `territory_rollup_snapshots` | Rollups estocológicos folha-direta pré-computados (`P10/P50/P90`, Gini, Leontief, LPA2v, `data_epoch_sha256` anti-burn de histerese/FROST) | `(mesh_id, territory_id, valid_year, metric_code)` | `territory_id -> territories(id)` |
| 45 | `protected_signal_dead_drops` | Dead-drop cifrado do Canal Seguro v2 (`super_bucket 0..7`, `bucket_seq`, `day_epoch`, `box_quota_hmac`, `payload_b64`, `padded_len`) | `seq` (`INTEGER`) | FIFO `<= 64` mensagens por super-bucket; feed jamais retorna `box_id` ou timestamp em segundos |

### 1.7 Extensões da Fase 2: Jurisdições Classe (ii), Fluxos Fiscais Epistêmicos, Concessões & Fluxos Intermunicipais (`#46`–`#51`)

| # | Tabela | Papel Funcional | Chave Primária | Detalhes & Chaves Principais |
| :-: | :--- | :--- | :--- | :--- |
| 46 | `authority_jurisdiction_meshes` | Camadas Classe (ii) e jurisdições transversais (`dsei_sesai`, `terra_indigena`, `quilombo`, `resex`, `favela_comunidade_urbana`, `rm_ride`, `sus_cir`, `munic_consortia`, `watershed_basin`, `biome`, `custom_jurisdiction`) | `id` (`TEXT`) | `authority_unit_id -> authority_units(id)`, `territory_id -> territories(id)`, `excludes_municipal_prefecture` |
| 47 | `fiscal_flow_edges` | Arestas de rastro fiscal com tipagem epistêmica estrita (`DeterministicKey`, `StructuralAffiliation`, `FungiblePool`, `OpaqueGap`) e `weight_cents` | `id` (`TEXT`) | `territory_id -> territories(id)`, `policy_domain_code -> policy_domains(code)`, `contract_id -> public_contracts(id)`, `cnpj_root_8` |
| 48 | `regulated_concessions` | Concessões reguladas (saneamento, energia, transporte, resíduos) vinculando Poder Concedente, Agência Reguladora e PROCON | `id` (`TEXT`) | `granting_authority_id`, `regulator_authority_id`, `consumer_authority_id -> authority_units(id)`, `contractor_id -> contractors(id)`, `cnpj_root_8` |
| 49 | `municipality_concessions` | Vínculo N:N município × concessão regulada por macrocampo e delegação (`concession`, `ppp`, `program_contract`, etc.) | `(concession_id, territory_id, policy_domain_code)` | `concession_id -> regulated_concessions(id)`, `territory_id -> territories(id)` |
| 50 | `contract_target_territories` | Territórios-alvo de contratos estaduais multi-municipais, consórcios e federais locais sem duplicar contratos | `(contract_id, territory_id)` | `contract_id -> public_contracts(id)`, `territory_id -> territories(id)`, `allocation_share_ppm` |
| 51 | `territory_flows` | Fluxos intermunicipais assimétricos `satélite -> polo` (`regic_2018`, `datasus_sih_od`, `commuting`, `consortium_hub`, `watershed_flow`) | `id` (`INTEGER`) | `origin/destination_territory_id -> territories(id)` |

*(Além dessas 6 tabelas, a migração `0004_phase2_fiscal_regulators_concessions` adicionou `contractors.cnpj_root_8` indexado, ampliou `authority_units.{scope_level,unit_kind,institution_taxonomy_code}`, incluiu vínculo contratado/concessão `target_subject_kind`/CNPJ/contrato em `algedonic_signals` e adicionou `intra_mun_sanitation_gap_ppm` / `favela_sanitation_gap_ppm` em `territory_rollup_snapshots`.)*

> **Bancos Isolados Complementares (fora do Lakehouse e fora das 54 tabelas públicas):**
> - **Cofre de Identidade LGPD (`data/capiba_identity.db`, `sql/identity_schema.sql`)**: **9 tabelas** (`citizen_accounts`, `citizen_sessions`, `citizen_temporary_stays`, `citizen_profile_updates`, `territorial_pass_daily_counters`, `citizen_email_challenges`, `govbr_oauth_states`, `govbr_pending_signups`, `schema_migrations`), todas com **0** registros no baseline.
> - **Custódia Bitemporal (`data/capiba_custody.redb`)**: `33 KB` (banco key-value `redb` para FROST `t-of-n` e recibos bitemporais).

---

## 2. Inventário de Conectores, Lakehouse Sync e Flags CLI

### 2.1 Módulos em `crates/capiba-etl/src/connectors/` e Orquestração Nacional

O diretório `crates/capiba-etl/src/connectors/` contém os conectores modulares por fonte oficial, apoiados por `crates/capiba-etl/src/national/orchestrator/` e `crates/capiba-etl/src/national/city_detail.rs`:

| # | Módulo (`crates/capiba-etl/src/connectors/`) | Eixo | `source_code` Principal | Fonte / Endpoint / Dump | Tabelas Alvo | Estado & Gargalo Identificado no Código |
| :-: | :--- | :-: | :--- | :--- | :--- | :--- |
| 1 | `siconfi.rs` | **A** | `siconfi_loa` | `apidatalake.tesouro.gov.br/ords/siconfi/tt/dca` e `/tt/entes` | `budget_execution_loa`, `territory_data_provenance` | Consulta apenas anos `[2023, 2022]` (sem 2024) e por município (`timeout 12s`); DF tratado corretamente como `inapplicable`. |
| 2 | `pncp.rs` | **A** | `pncp_contracts` | `pncp.gov.br/api/consulta/v1/contratos`, `/api/pncp/v1/orgaos` | `contractors`, `public_contracts`, `territory_data_provenance` | Janelas `<= 365d` já corrigidas (`2024–2026`), mas depende do CNPJ do ente (via SICONFI `/tt/entes`) e sofre timeouts/HTTP 422 legados em `317` municípios. |
| 3 | `qsa.rs` | **A** | `rfb_qsa` | `brasilapi.com.br/api/cnpj/v1/{digits}` (fallback `minhareceita.org/{digits}`) | `contractor_partners_qsa`, `contractors`, `territory_data_provenance` | Limite padrão de `50` CNPJs no `--sync-qsa` e `5` no `--sync-pncp`; depende da existência prévia de contratos em `public_contracts`. |
| 4 | `amendments.rs` | **A** | `parliamentary_amendments` | `api.transferegov.gestao.gov.br/transferenciasespeciais/plano_acao_especial` | `parliamentary_amendments`, `mandates`, `authority_units`, `territory_data_provenance` | Filtro por `nome_beneficiario_plano_acao=ilike.*MUNICIPIO*...` (`limit=50`, `timeout 10s`); `paid_cents` gravado como `0` (só soma custeio + investimento alocados). |
| 5 | `cnes.rs` | **B** | `cnes_datasus` | `apidadosabertos.saude.gov.br/cnes/estabelecimentos` (tipos `2,70,73,5`) | `public_facilities`, `territory_data_provenance` | `limit=25` por tipo (teto `60` por cidade), `timeout 10s`; não foi reexecutado nos `275` municípios ativados offline. |
| 6 | `inep.rs` | **B** | `inep_censo_escolar` | `download.inep.gov.br/dados_abertos/microdados_censo_escolar_2024.zip` ou `data/raw/inep/microdados_censo_escolar_2024.zip` | `public_facilities`, `territory_data_provenance` | **Dump local de 33 MB já presente em `data/raw/inep/`**; só foi aplicado a `178` municípios de PE, faltando `314` municípios ativos e demais UFs. |
| 7 | `suas.rs` | **B** | `censo_suas_mds` | `aplicacoes.mds.gov.br/cadsuas/` (e cache local `data/raw/suas/`) | `public_facilities`, `territory_data_provenance` | Scrape/consulta CadSUAS; `178` municípios de PE ingeridos, `314` ativos ainda `connector_pending`. |
| 8 | `sipia.rs` | **B** | `sipia_conselhos_tutelares` | `www.sipia.gov.br/` e API `dados.gov.br` (`SIPIA-CT`) | `authority_units`, `public_facilities`, `territory_data_provenance` | `www.sipia.gov.br` retorna `HTTP 502` e `dados.gov.br` exige `DADOS_GOV_API_KEY` (`HTTP 401`); `data/raw/sipia/` vazio. |
| 9 | `oscs.rs` | **B** | `mapa_oscs_ipea` | `mapaosc.ipea.gov.br/download/20260806_MOSC_baseDivulgacao.csv` (local `data/raw/oscs/`) | `public_facilities`, `community_orgs`, `territory_data_provenance` | **CSV local de 329 MB já presente em `data/raw/oscs/`**; só aplicado a `178` municípios de PE, faltando `314` ativos e demais UFs. |
| 10 | `cultural_maps.rs` | **B** | `mapas_culturais` | `mapas.cultura.gov.br/api/space/find` ou `--import-mapas-culturais <json>` | `public_facilities`, `territory_data_provenance` | **Zero registros em `territory_data_provenance`**; nunca foi executado no banco atual. |
| 11 | `ibge.rs` | **C / E** | `ibge_censo2022_detalhado`, `ibge_malhas_bairros_setores`, `ibge_regions_2017` | IBGE Agregado `9514` (`0–17`/`0–3`), Localidades (`distritos`/`subdistritos`), `Agregados_por_bairros_basico_BR_20260520.zip` e snapshot estático offline `data/static/ibge_regions_2017.json` (`5.571` municípios, `510` RGIs, `133` RGInts) | `territory_indicators`, `territories`, `territory_meshes`, `territory_memberships`, `territory_closure`, `territory_data_provenance` | Agregado `9514` é consultado município a município em `city_detail.rs` no baseline; `ibge.rs` carrega o snapshot regional offline (`5.571`/`510`/`133`) para popular Plano B sem dependência de rede. |
| 12 | `outcomes.rs` | **C** | `inep_ideb_snis_sim`, `ibge_censo2022_renda_setores`, `ibge_pib_municipal_5938` | IBGE Pesquisas `40` (IDEB), `39` (SIM), `38` (PIB pc) + Agregados `10295` (Renda) e `5938` (PIB) | `territory_indicators`, `territory_data_provenance` | Agregados `10295`/`5938` cobrem 5.570 municípios em lote, mas `sync_outcomes_batch` tem flag `active_only` e os 275 offline ficaram sem IDEB/SIM. |
| 13 | `chamber_deputies.rs` | **D** | `camara_deputados_mandatos` | `dadosabertos.camara.leg.br/api/v2/deputados?idLegislatura=57` | `mandates`, `authority_units`, `territory_data_provenance` | `648` deputados ingeridos nas `27` UFs (`reference_year = 2022`). |
| 14 | `federal_senate.rs` | **D** | `senado_federal_mandatos` | `legis.senado.leg.br/dadosabertos/senador/lista/atual.json` | `mandates`, `authority_units`, `territory_data_provenance` | `81` senadores ingeridos nas `27` UFs (`reference_year = 2026`). |
| 15 | `tse.rs` | **D** | `tse_eleicoes_2022_est_fed`, `tse_eleicoes_2024_municipal`, `tse_eleicoes_2026_est_fed` | `cdn.tse.jus.br/estatistica/sead/odsele/{consulta_cand,votacao_candidato_munzona}` ou ZIP/CSV local | `mandates`, `mandate_territory_votes`, `authority_units`, `territory_data_provenance` | CDN do TSE bloqueado/indisponível e `data/raw/tse/` sem ZIPs de candidatos/votos — **0** prefeitos, vereadores, governadores ou votos nominais no banco. |
| 16 | `ibge_neighborhood_geometries/` | **E** | `ibge_malhas_bairros_setores` | `geoftp.ibge.gov.br/.../censo_2022/bairros/gpkg/BR/BR_bairros_CD2022.gpkg` e GPKGs estaduais em `data/raw/ibge/` | `territories`, `data/static/municipalities/*.geojson`, `territory_data_provenance` | `1.024` municípios com malha vetorial GPKG ingerida; distritos/setores cobertos parcialmente (`14` UFs com setores em `data/raw/ibge/`). |
| 17 | `channels.rs` | **F** | `falabr_cgu_ouvidorias`, `canais_institucionais_verificados` | Seed federal verificada (Fala.BR, MPF, DPU, TCU, MDHC/Disque 100, OuvSUS) + validação de domínios oficiais | `authority_units.official_channels_json`, `territory_data_provenance` | `br` (`8` canais) e `27` UFs (`513` canais) ingeridos; **`318` municípios ativos permanecem `connector_pending`**. |
| 18 | `hero_bank.rs` | *Assets* | — | Wikidata / Wikimedia Commons / pt.Wikipedia | `web/assets/hero/` e `data/hero-cache/` | Utilitário de imagens hero das capitais (não grava no SQLite nem em `territory_data_provenance`). |

*Orquestradores complementares em `crates/capiba-etl/src/national/`:*
- `national/orchestrator/`: sincroniza `municipalities_catalog` (`5.571`), garante fundação nacional/estadual (`authority_units`, `competence_routing_rules`), baixa em lote IBGE Agregados `4714` (população), `4712` (domicílios), `6805` (saneamento) e `9543` (alfabetização), além das malhas estaduais `data/static/states/br-{uf}.geojson`, e coordena ativação de municípios acima de `100.000` hab. (`--activate-above-pop`).
- `city_detail.rs`: executa a coleta paralela por município (`IBGE 9514`, `CNES`, `SICONFI`, `PNCP`, `TransfereGov`, `Outcomes`), extrai GeoJSON municipal da malha estadual e registra `connector_pending` para fontes de lote pendentes (`Eixo B`, `TSE`, `Eixo F`).

### 2.2 Auditoria de `crates/capiba-etl/src/lakehouse_sync.rs`

`sync_lakehouse_from_db` materializa as 5 camadas a partir do banco OLTP (`CivicSqlDb`) e das malhas GeoJSON locais:
1. **Pré-passo obrigatório**: `ensure_snapshots_populated(db)` — se `territory_stoch_snapshots` estiver vazia (caso do baseline atual: `0` linhas), recalcula e grava os snapshots estocológicos de todos os territórios elegíveis antes de exportar o Lakehouse.
2. **Camada Bronze CAS (`lakehouse.bronze.put_immutable_sync`)**:
   - Grava `territory_data_provenance` agrupada por `(axis_code, source_code)`.
   - Grava `territories_stoch_snapshots` (eixo `"A"`).
   - Grava `budget_execution_loa` (atualmente marcada sob eixo `"B"` no código) e `public_contracts` (atualmente marcada sob eixo `"C"` no código). *Nota de auditoria*: os rótulos de eixo no Bronze para LOA e Contratos divergem da taxonomia A–F (ambos são Eixo A) e não há objetos Bronze específicos para `parliamentary_amendments`, `public_facilities` ou `mandates`.
3. **Camadas Silver & Gold (`Iceberg` JSONL + `Parquet`)**:
   - Exporta 5 tabelas Silver: `OfficialIndicators` (lê `territory_stoch_snapshots` e `ref_year`, gerando também `warehouse/capiba/silver_official_indicators/latest.parquet`), `BudgetLoaSiconfi`, `ContractsPncp`, `QsaRelations` (Zero-PII via `partner_doc_hash`) e `CivicEventsPublic` (`algedonic_signals` + `field_audits_s3star`).
   - Calcula `gold_snapshots` via `lakehouse.iceberg.compute_gold_snapshots_sync` e grava `warehouse/capiba/gold_territory_stoch_snapshots/latest.parquet`.
   - *Lacunas identificadas no código atual*: `parliamentary_amendments`, `public_facilities`, `mandates` e métricas granulares de `territory_indicators` ainda não possuem tabelas Silver/Parquet próprias em `lakehouse_sync.rs`.
4. **Camada Geoespacial (`PMTiles v3`)**:
   - Varre `data/geojson-cache/`, `data/static/municipalities/`, `data/static/recife_rpas.geojson` e `data/static/states/`, com fallback determinístico de caixa delimitadora (`±0,025°` em micrograus) apenas para territórios com centroide sem polígono em disco, gravando `<lakehouse_dir>/geo/capiba_br_territories.pmtiles` e espelho em `<lakehouse_dir>/tiles/br.pmtiles`.
5. **Camada Vetorial Híbrida (`LocalHybridVectorStore` + `ParquetVectorStore`)**:
   - Alimenta até 5 coleções via `sanitize_signal_text` (`SanitizedSummary`): `vec_public_documents` (territórios + proveniências `ingested`/`measured_zero`/`entity_omission_verified`), `vec_pncp_contracts`, `vec_sanitized_signals`, `vec_legal_loa_corpus` (`budget_execution_loa`) e `vec_responses_and_s3star` (`field_audits_s3star`).
   - *Lacuna*: no baseline atual, `algedonic_signals` (`0`) e `field_audits_s3star` (`0`) deixam 2 coleções vazias; além disso, emendas parlamentares, equipamentos públicos, mandatos e alertas QSA/sanções ainda não geram chunks vetoriais.
6. **Grafo CSR (`CsrCivicGraph`) e Manifesto**:
   - Reconstrói o grafo determinístico (`Contractor`, `Partner`, `Contract`, `Amendment`, `Mandate`, `Territory`) em RAM e gera `LakehouseForkManifest` com `manifest_sha256_hex`.

### 2.3 Flags e Subcomandos CLI (`crates/capiba-etl/src/main.rs`)

- **Subcomandos dedicados** (tratados antes do parser principal):
  - `purge-synthetic (--db <path> | --postgres-url <url>)`
  - `migrate-identity (--db <path> | --postgres-url <url>) (--identity-db <path> | --identity-postgres-url <url>)`
  - `sync-tse-dump (--db <path> | --postgres-url <url>) --cand-zip <zip> [--votes-zip <zip>] --year <2022|2024|2026> [--expected-cand-sha256 <hex>] [--expected-votes-sha256 <hex>] [--uf <UF>]`
  - `re-enrich-offline (--db <path> | --postgres-url <url>) [--static-dir <dir>] [--limit <N>] [--online] [--dry-run]`
  - `sync-hero-bank [--output|--out-dir <dir>] [--capitals]`
- **Flags globais & de modo**: `--online`, `--offline`, `--db-path <path>`, `--postgres-url <url>`, `--static-dir <dir>`, `--uf <UF>`, `--limit <N>`, `--years <y1,y2,...>`.
- **Orquestração nacional / ativação**: `--brasil` / `--brazil` / `--nacional`, `--sync-catalog`, `--activate-above-pop [N]`, `--ibge <código>`, `--city <nome> --uf <UF>`.
- **Conectores modulares**: `--sync-pncp`, `--sync-qsa`, `--sync-tse`, `--sync-senado`, `--sync-suas`, `--sync-inep`, `--sync-oscs`, `--sync-sipia`, `--sync-mapas-culturais`, `--sync-outcomes`, `--sync-outcomes-all`, `--sync-bairros`, `--sync-bairros-geojson`, `--sync-setores-rurais`.
- **Importadores locais, Lakehouse e Corpus Bundle**: `--import-tse-cand <csv>`, `--import-inep <csv>`, `--import-mapas-culturais <json>`, `--sync-lakehouse [--lakehouse-dir <dir>]`, `--export-corpus-bundle <dir> [--signing-seed <seed>]`, `--apply-corpus-bundle <dir>`.

---

## 3. Matriz Exata de Cobertura por Eixo (A–F) e `source_code × status`

A tabela abaixo consolida todas as **34.481 linhas** de `territory_data_provenance` no baseline (cobrindo `5.598` territórios distintos: `1` país, `27` UFs e `5.570` municípios — ficando de fora apenas `Boa Esperança do Norte/MT`, emancipado pós-Censo 2022).

### 3.1 Matriz `Eixo × source_code × status` (Baseline)

| Eixo | `source_code` | Nível Territorial | `ingested` | `entity_omission_verified` | `connector_pending` | `source_unavailable` | `measured_zero` | `inapplicable` | Total Linhas | `SUM(records_count)` | Anos Ref. |
| :-: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **A** | `siconfi_loa` | Município | 42 | 0 | 0 | 275 | 0 | 1 | **318** | 403 | 2022–2023 |
| **A** | `pncp_contracts` | Município | 1 | 1 | 0 | 317 | 0 | 0 | **319** | 45 | 2024–2025 |
| **A** | `rfb_qsa` | Município | 1 | 0 | 317 | 0 | 0 | 1 | **319** | 12 | 2026 |
| **A** | `parliamentary_amendments` | Município | 40 | 0 | 0 | 275 | 3 | 0 | **318** | 763 | 2024 |
| **B** | `cnes_datasus` | Município | 43 | 0 | 0 | 275 | 0 | 0 | **318** | 2.044 | 2025 |
| **B** | `inep_censo_escolar` | Município | 178 | 0 | 314 | 0 | 0 | 0 | **492** | 5.351 | 2024 |
| **B** | `censo_suas_mds` | Município | 178 | 0 | 314 | 0 | 0 | 0 | **492** | 510 | 2026 |
| **B** | `mapa_oscs_ipea` | Município | 178 | 0 | 314 | 0 | 0 | 0 | **492** | 18.405 | 2026 |
| **B** | `sipia_conselhos_tutelares` | Município | 0 | 0 | 314 | 178 | 0 | 0 | **492** | 0 | — |
| **B** | `mapas_culturais` | — | 0 | 0 | 0 | 0 | 0 | 0 | **0** | 0 | — |
| **C** | `ibge_censo2022_pop` | Município | 318 | 0 | 0 | 0 | 0 | 0 | **318** | 1.272 | 2022 |
| **C** | `ibge_censo2022_detalhado` | Município | 43 | 0 | 0 | 275 | 0 | 0 | **318** | 86 | 2022 |
| **C** | `ibge_censo2022_renda_setores` | Município | 5.295 | 0 | 275 | 0 | 0 | 0 | **5.570** | 5.295 | 2022 |
| **C** | `ibge_pib_municipal_5938` | Município | 5.570 | 0 | 0 | 0 | 0 | 0 | **5.570** | 5.570 | 2021 |
| **C** | `inep_ideb_snis_sim` | Município | 44 | 0 | 0 | 275 | 0 | 0 | **319** | 176 | 2023 |
| **D** | `camara_deputados_mandatos` | Estado (UF) | 27 | 0 | 0 | 0 | 0 | 0 | **27** | 648 | 2022 |
| **D** | `senado_federal_mandatos` | Estado (UF) | 27 | 0 | 0 | 0 | 0 | 0 | **27** | 81 | 2026 |
| **D** | `tse_eleicoes_2022_est_fed` | País + UF + Mun. | 0 | 0 | 275 | 5.323 | 0 | 0 | **5.598** | 0 | 2022 |
| **D** | `tse_eleicoes_2024_municipal` | Município | 0 | 0 | 275 | 5.295 | 0 | 0 | **5.570** | 0 | 2024 |
| **D** | `tse_eleicoes_2026_est_fed` | País + UF + Mun. | 0 | 0 | 0 | 5.598 | 0 | 0 | **5.598** | 0 | 2026 |
| **E** | `ibge_malhas_municipais` | Município | 318 | 0 | 0 | 0 | 0 | 0 | **318** | 3.068 | 2022 |
| **E** | `ibge_malhas_bairros_setores` | Município | 1.024 | 0 | 0 | 0 | 0 | 0 | **1.024** | 37.584 | 2022 |
| **F** | `falabr_cgu_ouvidorias` | País + Município | 1 | 0 | 318 | 0 | 0 | 0 | **319** | 8 | 2026 |
| **F** | `canais_institucionais_verificados` | UF + Município | 27 | 0 | 318 | 0 | 0 | 0 | **345** | 513 | 2026 |
| **Total** | **24 `source_code`s** | **País / UF / Mun.** | **13.355** | **1** | **3.034** | **18.086** | **3** | **2** | **34.481** | **81.834** | — |

### 3.2 Detalhamento Exato do que Falta nos 319 Municípios Ativos e nos 5.571 Totais

#### Nos 319 Municípios Ativos (`authority_units` via `authority_territories`)
Os 319 municípios ativos dividem-se em três perfis no baseline:
1. **`42` municípios ativados online em `2026-12-03`** (capitais e polos): possuem `siconfi_loa`, `parliamentary_amendments` (`40` + `3` `measured_zero`), `cnes_datasus` (`43` c/ Recife/Olinda/etc.), `ibge_censo2022_detalhado` (`43`) e `inep_ideb_snis_sim` (`44`).
2. **`br-pe-recife` (`2611606`)**: possui apenas **13** linhas em `territory_data_provenance` (falta registro formal de proveniência para `siconfi_loa`, `parliamentary_amendments`, `cnes_datasus`, `ibge_censo2022_pop`, `ibge_censo2022_detalhado`, `ibge_malhas_municipais`, `falabr_cgu_ouvidorias` e `canais_institucionais_verificados`, embora tenha dados piloto em `budget_execution_loa` e `public_facilities`).
3. **`275` municípios (`>= 100 mil hab.`) ativados em modo offline em `2026-12-04 11:15`**: gravados com `"Modo offline ou código IBGE inválido."` como `source_unavailable` em **6 fontes vivas** (`siconfi_loa`, `parliamentary_amendments`, `cnes_datasus`, `ibge_censo2022_detalhado`, `inep_ideb_snis_sim`, além de `pncp_contracts`) e `connector_pending` em `ibge_censo2022_renda_setores`, `tse_eleicoes_2022_est_fed` e `tse_eleicoes_2024_municipal`.

Logo, nos **319 municípios ativos**, falta exatamente:
- **Eixo A**: `pncp_contracts` em **317** municípios ativos (`source_unavailable`); `rfb_qsa` em **317** (`connector_pending`); `siconfi_loa` e `parliamentary_amendments` nos **275** municípios offline (`+ Recife` sem proveniência formal).
- **Eixo B**: `inep_censo_escolar`, `censo_suas_mds` e `mapa_oscs_ipea` em **314** municípios ativos (`connector_pending` — apenas 5 ativos de PE foram ingeridos no lote de 178); `cnes_datasus` nos **275** offline (`+ Recife`); `sipia_conselhos_tutelares` em **314** (`connector_pending`) + **5** ativos de PE em `source_unavailable`; `mapas_culturais` nos **319** (`0` linhas).
- **Eixo C**: `ibge_censo2022_detalhado` (`0–17`/`0–3`) e `inep_ideb_snis_sim` nos **275** offline; `ibge_censo2022_renda_setores` em **275** (`connector_pending`); `ibge_censo2022_pop` para `Recife` (`1`).
- **Eixo D**: `tse_eleicoes_2024_municipal`, `tse_eleicoes_2022_est_fed` e `tse_eleicoes_2026_est_fed` em **todos os 319** municípios ativos (ou `source_unavailable` ou `connector_pending`, com `0` prefeitos, vereadores e votos nominais).
- **Eixo E**: `ibge_malhas_bairros_setores` cobre `1.024` municípios (nem todos os 319 têm setores rurais/subdistritos, e `data/raw/ibge/` cobre apenas `14` UFs de distritos/setores); `ibge_malhas_municipais` sem linha de proveniência em `Recife`.
- **Eixo F**: `falabr_cgu_ouvidorias` e `canais_institucionais_verificados` com **318** municípios ativos em `connector_pending` (e `Recife` sem linha).

#### Nos 5.571 Municípios Totais
- **Cobertura nacional quase completa (`5.570 / 5.571`)** já existe apenas em `territory_indicators` para `populacao_total`, `domicilios_ocupados`, `taxa_alfabetizacao_pct`, `renda_domiciliar_per_capita_brl`, `pib_municipal_mil_brl`, `pib_per_capita_brl` (`5.570`) e `saneamento_adequado_pct` (`5.545`).
- **Faltam em ~5.252+ municípios não ativados (`5.571 - 319`)**: ativação institucional (`authority_units` / `competence_routing_rules`), `siconfi_loa`, `pncp_contracts`, `rfb_qsa`, `parliamentary_amendments`, `cnes_datasus`, `ibge_censo2022_detalhado` (`0–17`/`0–3`), `inep_ideb_snis_sim`, `censo_suas_mds` (`5.393` faltantes), `inep_censo_escolar` (`5.393` faltantes), `mapa_oscs_ipea` (`5.393` faltantes), `mapas_culturais` (`5.571` faltantes), `sipia_conselhos_tutelares` (`5.571` faltantes), TSE `2022/2024/2026` (`5.571` faltantes), `ibge_malhas_bairros_setores` (`4.547` municípios sem setores/bairros GPKG) e canais municipais verificados (Eixo F).
- **Caso especial (`5.571º` município)**: `Boa Esperança do Norte (MT)` (`5101837`) não possui nenhuma linha em `territory_data_provenance` nem em `territory_indicators`.

---

## 4. Lacunas Priorizadas (Baseline Fase 1)

| Prioridade | Lacuna | Escopo Afetado | Causa-Raiz Observada | Ação Recomendada |
| :---: | :--- | :--- | :--- | :--- |
| **P0** | **275 municípios ativos com `source_unavailable` ("Modo offline")** | Eixos A, B, C (`siconfi`, `amendments`, `cnes`, `ibge 9514`, `outcomes`) | Ativação em lote (`2026-12-04`) rodou sem `--online`, além de consultas unitárias por município em `ibge 9514` em vez de lote `N6[all]`. | Rodar `--sync-outcomes-all --online`, `--re-enrich-offline --online`, e converter IBGE `9514` (e SICONFI/Emendas onde viável) para lote nacional/por UF. |
| **P0** | **Eixo B com `314` ativos `connector_pending` tendo dumps locais prontos** | `inep_censo_escolar` (`33 MB` local), `mapa_oscs_ipea` (`329 MB` local), `censo_suas_mds` | Dumps de INEP e OSCs já estão em `data/raw/`, mas só foram processados para `178` cidades de PE. | Executar `--sync-inep`, `--sync-oscs` e `--sync-suas` imediatamente sobre os `319+` ativos (ou nacional). |
| **P0** | **PNCP + QSA quase zerados (`317` `source_unavailable` / `connector_pending`)** | Eixo A (`public_contracts`, `contractors`, `contractor_partners_qsa`) | Só `Olinda` (`45`) e `Petrolina` (`omissão`) rodaram após correção da janela 365d; `275` foram offline e `42` tinham `HTTP 422`/timeout antigo. | Corrigir resiliência/retry/descoberta de CNPJ em `pncp.rs` e executar `--sync-pncp` + `--sync-qsa` em escala. |
| **P0** | **Lakehouse `data/lakehouse/` ainda inexistente** | Todas as 5 camadas (Bronze, Silver/Gold Parquet, PMTiles, CSR, Vetorial) | `--sync-lakehouse` ainda não foi executado na base de produção. | Executar `--sync-lakehouse` no baseline (Fase 1) e novamente após enriquecimento da Fase 2, ampliando cobertura para emendas, equipamentos e novas fontes. |
| **P1** | **Eixo D sem mandatos municipais/estaduais nem votação territorial** | `5.571` municípios (`tse_eleicoes_2024_municipal`, `2022`, `2026`, `mandate_territory_votes`) | CDN do TSE bloqueado/WAF e ausência de dumps em `data/raw/tse/`. | Investigar API/espelho oficial do TSE (`divulgacandcontas` / dados abertos alternativos) ou ingestão verificada via `sync-tse-dump`. |
| **P1** | **`mapas_culturais` nunca executado e `sipia` bloqueado (`502`/`401`)** | Eixo B (`cultural_space`, `sports_space`, `ct_headquarters`) | `mapas_culturais` com `0` linhas de proveniência; `sipia.gov.br` fora do ar e `dados.gov.br` requer chave/dump manual. | Rodar `--sync-mapas-culturais` (iniciando por UF/lote) e buscar fonte alternativa/aberta para Conselhos Tutelares. |
| **P1** | **Eixo F municipal pendente (`318` municípios `connector_pending`)** | `falabr_cgu_ouvidorias`, `canais_institucionais_verificados` | Seed federal/estadual existe (`br` + `27` UFs), mas ouvidorias/portais municipais oficiais ainda não são descobertos automaticamente. | Integrar catálogo de ouvidorias municipais Fala.BR/CGU e portais oficiais municipais (SICONFI/Transparência). |
| **P2** | **Expansão de fontes nacionais de controle social & vulnerabilidade** | Eixos A, B, C (sanções, CAPAG, CadÚnico/Bolsa Família, saneamento/lixo/indígena-quilombola, desastres) | Fontes ainda não conectadas no `capiba-etl`. | Prospectar endpoints `HTTP 200` (CGU CEIS/CNEP/CEPIM, Tesouro CAPAG, MDS/SAGI, Censo 2022 extras, S2iD/INPE) e integrar ao OLTP + Lakehouse. |

---

## 5. Estado Atual do Lakehouse (5 Camadas) e Caches Locais

### 5.1 As 5 Camadas em `data/lakehouse/` (Baseline)

No snapshot atual, **`data/lakehouse/` não existe em disco** (`No such file or directory`). A arquitetura implementada em `crates/capiba-lakehouse` e `crates/capiba-etl/src/lakehouse_sync.rs` define a seguinte estrutura a ser materializada por `--sync-lakehouse`:

| Camada | Implementação Rust | Estrutura Prevista em `data/lakehouse/` | Estado no Baseline | Lacunas / Oportunidades no `lakehouse_sync.rs` |
| :-: | :--- | :--- | :---: | :--- |
| **1. Bronze CAS** | `bronze.rs` (`LocalFsBronzeCas`) e `s3_bronze.rs` | `bronze/<axis>/<source_code>/<xx>/<sha256>.{blob,meta.json}` + `bronze/_by_sha256/<sha256>.json` | **Não materializada** | Rotula `budget_execution_loa` como eixo `"B"` e `public_contracts` como `"C"` (ambos são Eixo A); não grava objetos para emendas, equipamentos ou mandatos. |
| **2. Prata (Iceberg/Parquet)** | `iceberg.rs` + `iceberg_parquet.rs` | `warehouse/capiba/{silver_official_indicators,silver_budget_loa_siconfi,silver_contracts_pncp,silver_qsa_relations,silver_civic_events_public}/metadata/*.metadata.json` + `silver_official_indicators/latest.parquet` | **Não materializada** | Apenas `OfficialIndicators` grava Parquet (`latest.parquet`); ainda não há tabelas Silver para `parliamentary_amendments`, `public_facilities`, `mandates` ou sanções. |
| **3. Ouro (Pure-TCB + PMTiles)** | `iceberg.rs` + `iceberg_parquet.rs` + `geo.rs` | `warehouse/capiba/gold_territory_stoch_snapshots/latest.parquet` + `geo/capiba_br_territories.pmtiles` + `tiles/br.pmtiles` | **Não materializada** | `territory_stoch_snapshots` está com `0` linhas no DB (será preenchida por `ensure_snapshots_populated` na primeira execução de `--sync-lakehouse`). |
| **4. Vetorial + BM25 Híbrido** | `vector.rs` + `iceberg_parquet.rs` (`ParquetVectorStore`) | `vector/<coleção>/` e `vector_parquet/<coleção>/{v*.parquet,manifest.json}` (`5` coleções) | **Não materializada** | `vec_sanitized_signals` e `vec_responses_and_s3star` ficarão vazias (0 registros no DB); emendas, equipamentos e mandatos ainda não geram chunks sanitizados. |
| **5. Grafo CSR & Manifesto** | `graph.rs` + `lib.rs` (`build_full_fork_manifest`) | Estrutura CSR em RAM (`Contractor`, `Partner`, `Contract`, `Amendment`, `Mandate`, `Territory`) + `LakehouseForkManifest` (`manifest_sha256_hex`) | **Não materializada** | Grafo CSR atualmente é reconstruído em memória; Manifesto de Fork consolida hashes de Bronze, Iceberg, PMTiles, CSR e Vetorial. |

### 5.2 Inventário de Caches e Dumps Locais (`data/`)

| Diretório / Arquivo | Tamanho | Conteúdo Verificado no Baseline |
| :--- | ---: | :--- |
| `data/capiba_brasil.db` | ~122 MB *(24 MB compactado/alocado em blocos)* | Banco OLTP SQLite principal (`37` tabelas, `44.160` territórios, `34.481` proveniências). |
| `data/capiba_identity.db` | 9,0 KB | Banco LGPD isolado (`8` tabelas vazias). |
| `data/capiba_custody.redb` | 33 KB | Custódia L24 / FROST `redb`. |
| `data/raw/ibge/` | **1,3 GB** | **44 arquivos `.gpkg`** do Censo 2022: `BR_bairros_CD2022.gpkg` (`53 MB`) + GPKGs de distritos (`17` UFs: AC, AM, BA, DF, ES, GO, MA, MG, MS, MT, PA, PE, PR, RJ, RS, SP, TO), subdistritos (`14` UFs) e setores (`12` UFs: AC, AM, BA, GO, MA, MG, PA, PE, PR, RS, SP, TO). |
| `data/raw/inep/` | **33 MB** | `microdados_censo_escolar_2024.zip` (pronto para `--sync-inep`). |
| `data/raw/oscs/` | **156 MB** *(329 MB aparente)* | `20260806_MOSC_baseDivulgacao.csv` (pronto para `--sync-oscs`). |
| `data/raw/suas/` | **45 KB** | `cadsuas_pe.json` (`191 KB` aparente; apenas PE em cache local). |
| `data/raw/tse/` | **57 KB** | `camara_deputados_leg57.json` (`295 KB` aparente; sem ZIPs TSE `consulta_cand` / `votacao_candidato_munzona`). |
| `data/raw/sipia/` | **0 B** | Diretório vazio. |
| `data/static/` | **14 MB** | `ibge_divisions.json` (`569 KB`), `states/` (`27` GeoJSONs estaduais, `1,7 MB`), `municipalities/` (`1.024` GeoJSONs municipais, `13 MB`). |
| `data/geojson-cache/` | **312 KB** | `3` arquivos: `br-am-manaus.geojson` (`571 KB` ap.), `br-pe-jatauba.geojson` (`90 KB`), `br-pe-recife.geojson` (`168 KB`). |
| `data/wiki-cache/` | **63 KB** | `6` arquivos `.wiki.json` (`1302603`, `2609600`, `2611606`, `2927408`, `3550308`, `4314902`). |
| `data/hero-cache/` | **1,6 MB** | `2609600.img` (`1,6 MB`) e `2609600.meta.json` (`221 B`). |

---

## 6. Novas Fontes Oficiais Integradas & Correções da Fase 2

Além das correções críticas nos conectores existentes (`ibge.rs` lote `N6[all]` na Tabela `9514`, `cultural_maps.rs` domínio `mapa.cultura.gov.br` + Codd A-mark, `siconfi.rs` ano `2024` + `RREO`/`RGF`, `cnes.rs` `/services/` + FTP Bulk `BASE_DE_DADOS_CNES_202610.ZIP` sem teto de 60, `amendments.rs` paginação bulk `limit=1000`, `outcomes.rs` série IDEB `2017–2023`, `inep.rs` Anti-Wald preservando escolas paralisadas/extintas + infra, `qsa.rs` WebDAV RFB `2026-11/` semi-join `30` ZIPs / `7,1 GB`), foram integrados os seguintes conectores novos:

| Fonte / Conector | Eixo | `source_code` | Origem Oficial Verificada (`HTTP 200` / FTP) | Tabela(s) Alvo & Principais Métricas | Flag CLI | Cobertura Alcançada (Pós-Rodada Final) |
| :--- | :-: | :--- | :--- | :--- | :--- | :--- |
| **CGU Sanções (`cgu_sancoes.rs`)** | **A** | `cgu_ceis_cnep_cepim`, `cgu_ceaf_expulsoes` | `portaldatransparencia.gov.br/download-de-dados/{ceis,cnep,cepim,ceaf}` (CEIS/CNEP filtro estrito PJ; CEAF agregado Zero-PII) | `contractors.metadata_json`, `public_facilities.metadata_json`, `territory_indicators`, Grafo CSR (`SanctionedBy`) | `--sync-cgu-sancoes` | `14.632` CEIS PJ + `1.836` CNEP PJ + `3.499` CEPIM + `3.990` CEAF agregadas; `5` contratados e `406` OSCs sinalizados (`374` `ingested` CEIS/CNEP/CEPIM; `15` CEAF). |
| **Tesouro CAPAG 2026 (`capag.rs`)** | **A** | `tesouro_capag_2026` | `tesourotransparente.gov.br/ckan/.../capag-municipios-posicao-2026-set-1.xlsx` + CSV Estados 2026 | `territory_indicators` (`capag_nota_score`, Dívida Consolidada, RCL, Indicadores 1–3, CCONF) | `--sync-capag` | `5.493` `ingested` (`5.466` muns + `27` UFs) + `102` `measured_zero` (`19.650` indicadores). |
| **SICONFI RREO/RGF & Tesouro Transferências (`siconfi.rs`)** | **A** | `siconfi_rreo`, `siconfi_rgf`, `tesouro_transferencias` | `apidatalake.tesouro.gov.br/ords/siconfi/tt/{rreo,rgf}` (`2019–2025`) + CKAN (`fundeb`, `fpm`, transferências mensais via `tabmun.csv`) | `budget_execution_loa` (`loa_authorized`, `authorized_cents` real) + `territory_indicators` | `--sync-siconfi-rreo`, `--sync-tesouro-transferencias` | `306` `ingested` RREO (`5.596` linhas LOA), `307` `ingested` RGF (`598` dcl/pessoal), `5.569` `ingested` Transferências (`38.983` FPM, `38.976` FUNDEB, `5.544` mensais provisórias). |
| **CGU Emendas ZIP (`cgu_emendas.rs`)** | **A** | `cgu_emendas_parlamentares` | `portaldatransparencia.gov.br/download-de-dados/emendas-parlamentares/UNICO` (`EmendasParlamentares.zip`) | `parliamentary_amendments` (`5.546` linhas em `1.921` muns), `mandates` (`205` autores), `territory_indicators` (`emendas_cgu_*`) | `--sync-cgu-emendas` | `5.424` municípios `ingested` (`37.728` registros auditados). |
| **TCE-PE & TCE-SP Captura-Recaptura (`tce_captura.rs`)** | **A** | `tce_pe_contratos`, `tce_sp_despesas` | `sistemas.tce.pe.gov.br/DadosAbertos/{Municipios,Contratos}!json` e `transparencia.tce.sp.gov.br/api/json/...` | `territory_indicators` (`tce_pe_contratos_qtd/valor_brl`, `tce_sp_despesas_qtd/valor_brl`) | `--sync-tce-pe`, `--sync-tce-sp` | TCE-PE: `39` `ingested` + `21` `measured_zero` (`13.822` contratos); TCE-SP: `30` `ingested` (`421.449` empenhos). |
| **IBGE Censo 2022 Extras (`ibge_extras.rs`)** | **C** | `ibge_censo2022_extras` | IBGE SIDRA `N6[all]` Tabelas `6803`, `6805`, `6892`, `9543`, `9578`, `9718`, `9883` | `territory_indicators` (água, esgoto, lixo, alfabetização 15+, quilombolas, indígenas, favelas) | `--sync-ibge-extras` | `5.570` municípios `ingested` (`35.969` registros; ex.: `4.833` com pop. indígena, `1.700` quilombola, `656` com favelas). |
| **IBGE Registro Civil Vital (`registro_civil.rs`)** | **C** | `ibge_registro_civil_vital` | IBGE SIDRA `agregados/2609` (`N6[all]`) e `2684` (por UF `2019–2024`) | `territory_indicators` (numeradores + denominador `registro_civil_nascidos_vivos`, óbitos `<1 ano`, causas externas, taxa 1k) | `--sync-registro-civil` | `5.570` municípios `ingested`, `128.419` indicadores multi-ano (`is_provisional=1` em 2024). |
| **IPEA Data & INPE Queimadas (`ipea_inpe.rs`)** | **C** | `ipeadata_indicadores`, `inpe_bdqueimadas` | `ipeadata.gov.br/api/odata4/ValoresSerie(...)` (`ADH_IDHM`, `ADH_GINI`, `AVIOL12_THOMIC`) + `dataserver-coids.inpe.br/queimadas/.../focos_mensal_br_*.csv` | `territory_indicators` (séries históricas `1980–2022` + focos/risco/FRP mensais Superfície Vital) | `--sync-ipea`, `--sync-inpe`, `--sync-ipea-inpe` | IPEA: `5.570` `ingested` (`226.803` pontos multi-ano); INPE: `1.832` municípios `ingested` (`58.487` focos). |
| **ANATEL Conectividade (`anatel.rs`)** | **C** | `anatel_conectividade` | `anatel.gov.br/dadosabertos/paineis_de_dados/acessos/acessos_{banda_larga_fixa,telefonia_movel}.zip` | `territory_indicators` (banda larga fixa, móvel, 4G/5G e densidades `/100hab`, viés digital $\rho_{R,Y}$) | `--sync-anatel` | `5.571` municípios `ingested`, `27.851` indicadores (`ref 2026-10`, `is_provisional=1`). |
| **Point-in-Polygon Equipamentos (`facility_geo.rs`)** | **E/B** | — | `data/static/municipalities/*.geojson` (`1.024`) + `data/raw/ibge/*.gpkg` (`44` GPKGs / `37.036` polígonos) | Reatribuição sub-municipal de `public_facilities.territory_id` via ray-casting puro-Rust | `--sync-facility-geo` | `366.761` equipamentos checados; `84.193` reatribuídos em `986` municípios (`52.239` bairros, `18.835` distritos/RPAs, `13.119` setores). |

*(Schema estendido em `sql/schema.sql` e `sql/schema_postgres.sql` totalizando **54 tabelas** públicas: além das colunas estocológicas adicionadas em `contractors.{metadata_json,cnpj_root_8}`, `public_contracts.metadata_json`, `contractor_partners_qsa.cpf_cnpj_socio`, `territory_indicators.{is_provisional,reference_period}`, `budget_execution_loa.{reference_period,is_provisional,budget_basis}` e `territory_data_provenance.{source_total_records,is_truncated,reference_period,is_provisional,budget_basis}`, inclui as 8 tabelas P0, as 6 tabelas da Fase 2: `authority_jurisdiction_meshes`, `fiscal_flow_edges`, `regulated_concessions`, `municipality_concessions`, `contract_target_territories` e `territory_flows`, e as 3 tabelas de custódia/âncora: `frost_consumed_nonces`, `frost_pending_nonces` e `merkle_anchors_log`.)*

---

## 7. Lakehouse 5 Camadas — Materialização e Enriquecimento (Fases 1 e 2)

A execução final de `--sync-lakehouse` materializou todas as 5 camadas públicas Zero-PII em `data/lakehouse/` (**`218 MB` em disco** / **`~717,7 MB` aparentes**; caches brutos locais em `data/raw/` passaram de `1,5 GB` para **`14 GB`** com CNES `715 MB`, RFB CNPJ `7,1 GB`, ANATEL `4,2 GB`, CGU Emendas `46 MB`, SICONFI `26 MB`, CAPAG `23 MB`, IPEA `9,4 MB`, INPE `4,2 MB`, CGU Sanções `4,1 MB`, Registro Civil `3,5 MB`).

| Métrica do `LakehouseSyncReport` / Auditoria em Disco | Baseline Pré-ETL | Pós-Fase 1 (`--sync-lakehouse` inicial) | Pós-Fase 2 (`--sync-lakehouse` enriquecido) | Variação (Baseline → Final) |
| :--- | :---: | :---: | :---: | :---: |
| **`bronze_objects_written` / `bronze_objects_total`** | `0 / 0` | `27 / 27` | **`46 / 76`** (`38 MB` disco / `302,44 MB` ap.) | **`+76` objetos CAS SHA-256** |
| **`silver_rows_written`** | `0` | `23.611` | **`29.396`** *(incrementais Iceberg)* | **`+29.396` (último commit)** |
| **`gold_snapshots_count`** | `0` | `23.093` | **`23.517`** | **`+23.517` snapshots Gold** |
| **`parquet_files_written` (Warehouse Silver + Gold)** | `0` | `2` (`silver_official` + `gold`) | **`4`** (+ `silver_territory_indicators` `3,5 MB` + `silver_parliamentary_amendments` `671 KB`) | **`+4` arquivos Parquet zero-float** |
| **`pmtiles_features_count` / `pmtiles_byte_len`** | `0 / 0 B` | `42.503 / 2.897.996 B` | **`42.503 / 2.897.996 B`** (`2,8 MB`, SHA-256 `93ceb3a6...dca9`) | **`+42.503` geometrias** |
| **`vector_chunks_upserted` / coleções atualizadas** | `0 / []` | `53.642` (`3` coleções) | **`197.381`** (`3` coleções ativas; `201.504` acumulados no `v3.parquet`) | **`+197.381` chunks sanitizados** |
| **`graph_nodes_count` (Grafo CSR)** | `0` | `1.929` | **`54.630`** *(inclui nós/arestas `SanctionedBy` CGU)* | **`+54.630` nós** |
| **`manifest_sha256_hex`** | — | `18f63334814848bd2abe31db4d231e1d8957d6996be6fec3d4d9b9dce67b18b` | **`508dbea268299f37d85d7abb5f868117a2d81afe063292972451be0a317a12b3`** | Selo de Fork Pacífico atualizado |

**Auditoria detalhada por camada em `data/lakehouse/` (Pós-Fase 2):**
1. **Camada 1 — Bronze CAS (`bronze/`, `38 MB` em disco / `302,44 MB` ap.)**: `76` blobs imutáveis indexados em `bronze/_by_sha256/*.json`, com eixos corrigidos para `budget_execution_loa` (`A`) e `public_contracts` (`A`), além de snapshots para `parliamentary_amendments` (`A`), `cgu_sanctions_matches` (`A`), `public_facilities_summary` (`B`), `territory_indicators_summary` (`C`) e `mandates` (`D`).
2. **Camada 2 & 3 — Prata & Ouro (`warehouse/capiba/`, `19 MB` em disco / `75,91 MB` ap.)**:
   - `silver_official_indicators/latest.parquet` (`226 KB`), `silver_territory_indicators/latest.parquet` (`3,5 MB`), `silver_parliamentary_amendments/latest.parquet` (`671 KB`) e `gold_territory_stoch_snapshots/latest.parquet` (`1,8 MB`, + `latest.json` `14,2 MB`), todos estritamente **zero-float** e com semântica Codd 4-estados.
   - Catálogos Iceberg JSONL particionados por `(uf, valid_year)` em `silver_official_indicators`, `silver_budget_loa_siconfi`, `silver_contracts_pncp` e `silver_qsa_relations` (Zero-PII).
3. **Camada 4 — Geoespacial (`geo/` `12 MB` + `tiles/` `2,8 MB`)**: `geo/capiba_br_territories.pmtiles` (`2.897.996 B`, `42.503` features), `geo/territories_geo.json` (`26 MB` ap.) e espelho `tiles/br.pmtiles` pronto para `HTTP 206`.
4. **Camada 5a — Vetorial + BM25 Híbrido (`vector/` `70 MB` + `vector_parquet/` `78 MB`)**: versões `v1` → `v2` → `v3.parquet` com `EmbeddingSpec` `capiba_local_hash/pt_ascii_trigram_v1` (`dims=64`, SHA-256 `f394e7f9...cabe9`) e `records_count`: `vec_public_documents` (**`148.318`**), `vec_legal_loa_corpus` (**`53.139`**) e `vec_pncp_contracts` (**`47`**). As coleções `vec_sanitized_signals` e `vec_responses_and_s3star` seguem vazias porque `algedonic_signals = 0` e `field_audits_s3star = 0`.
5. **Camada 5b — Grafo CSR (`graph.rs`)**: **`54.630`** nós em RAM cruzando `Contractor`, `Partner`, `Contract`, `Amendment`, `Mandate`, `Territory` e `Sanction` (`CGU CEIS/CNEP/CEPIM`).

---

## 8. Comparativo Antes × Pós-Onda A × Final (`data/capiba_brasil.db`)

| Métrica / Tabela / Status | Baseline (Fase 1) | Pós-Onda A | Pós-Fase 2 Final | Delta Total (Baseline → Final) |
| :--- | ---: | ---: | ---: | ---: |
| **Integridade (`PRAGMA integrity_check`)** | `ok` | `ok` | **`ok`** | Estável (`230 MB` disco / `1,1 GB` ap.) |
| **`territory_data_provenance` — `ingested`** | **13.355** | 78.585 | **109.202** | **+95.847** *(+717,7%)* |
| **`territory_data_provenance` — `entity_omission_verified`** | **1** | 1 | **1** | **0** |
| **`territory_data_provenance` — `connector_pending`** | **3.034** | 1.822 | **1.505** | **-1.529** *(-50,4%)* |
| **`territory_data_provenance` — `source_unavailable`** | **18.086** | 21.123 | **20.854** | **+2.768** *(inclui `4.123` Codd A-mark em `mapas_culturais`)* |
| **`territory_data_provenance` — `measured_zero`** | **3** | 257 | **278** | **+275** |
| **`territory_data_provenance` — `inapplicable`** | **2** | 5 | **3** | **+1** |
| **`territory_data_provenance` (Total de linhas)** | **34.481** | 101.793 | **131.843** | **+97.362** *(14.077 territórios distintos)* |
| **`territory_indicators` (Total / Duplicatas)** | **74.080** / n.a. | 589.436 / **0** | **779.312 / 0** | **+705.232** (`85` `metric_key`s distintos) |
| **`public_facilities` (Equipamentos + OSCs)** | **21.875** | 516.084 | **615.727** | **+593.852** (`188.012` em nível sub-municipal) |
| **`community_orgs` (OSCs pré-cadastradas)** | **2.656** | 66.429 | **66.429** | **+63.773** |
| **`budget_execution_loa`** | **408** | 5.776 | **5.776** | **+5.368** (`5.614` `loa_authorized` + `162` `dca_committed`) |
| **`contractors` / `public_contracts` / `contractor_partners_qsa`** | **41 / 45 / 12** | 41 / 45 / 56 | **41 / 45 / 58** | **0 / 0 / +46** *(+ `329.345` OSCs enriquecidas via QSA Bulk)* |
| **`parliamentary_amendments`** | **763** | 47.363 | **47.363** | **+46.600** (`41.817` TransfereGov + `5.546` CGU) |
| **`mandates` / `mandate_territory_votes`** | **968 / 0** | — | **1.641 / 0** | **+673 / 0** |
| **`territories` / `authority_units`** | **44.160 / 6.881** | — | **44.256 / 7.571** | **+96 / +690** |
| **`territory_stoch_snapshots`** | **0** | — | **300** | **+300** |
| **`audit_ledger` / `ledger_checkpoints` / `algedonic_notifications`** | **366 / 4 / 253** | — | **368 / 5 / 124.906** | **+2 / +1 / +124.653** |

---

## 9. Matriz Final de Proveniência, Conformidade das 6 Regras & Bloqueios Externos

### 9.1 Matriz Completa de `territory_data_provenance` Pós-Rodada Final (`131.843` linhas)

| Eixo | `source_code` | `ingested` | `measured_zero` | `inapplicable` | `entity_omission_verified` | `connector_pending` | `source_unavailable` | `SUM(records_count)` |
| :-: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **A** | `cgu_ceaf_expulsoes` | 15 | 0 | 0 | 0 | 0 | 0 | 4.579 |
| **A** | `cgu_ceis_cnep_cepim` | 374 | 0 | 0 | 0 | 0 | 0 | 20.378 |
| **A** | `cgu_emendas_parlamentares` | 5.424 | 0 | 0 | 0 | 0 | 0 | 37.728 |
| **A** | `parliamentary_amendments` | 5.435 | 136 | 0 | 0 | 0 | 0 | 41.817 |
| **A** | `pncp_contracts` | 1 | 0 | 0 | 1 | 0 | 317 | 45 |
| **A** | `rfb_qsa` | 14.041 | 0 | 0 | 0 | 0 | 0 | 329.381 |
| **A** | `siconfi_loa` | 318 | 0 | 1 | 0 | 0 | 0 | 2.910 |
| **A** | `siconfi_rgf` | 307 | 0 | 1 | 0 | 0 | 11 | 595 |
| **A** | `siconfi_rreo` | 306 | 0 | 1 | 0 | 0 | 12 | 5.596 |
| **A** | `tce_pe_contratos` | 39 | 21 | 0 | 0 | 0 | 0 | 13.822 |
| **A** | `tce_sp_despesas` | 30 | 0 | 0 | 0 | 0 | 0 | 421.449 |
| **A** | `tesouro_capag_2026` | 5.493 | 102 | 0 | 0 | 0 | 0 | 19.650 |
| **A** | `tesouro_transferencias` | 5.569 | 0 | 0 | 0 | 0 | 0 | 27.818 |
| **B** | `censo_suas_mds` | 5.558 | 12 | 0 | 0 | 0 | 0 | 12.345 |
| **B** | `cnes_datasus` | 5.571 | 0 | 0 | 0 | 0 | 0 | 104.487 |
| **B** | `inep_censo_escolar` | 5.570 | 1 | 0 | 0 | 0 | 0 | 162.977 |
| **B** | `mapa_oscs_ipea` | 5.566 | 4 | 0 | 0 | 0 | 0 | 618.149 |
| **B** | `mapas_culturais` | 1.448 | 0 | 0 | 0 | 0 | 4.123 | 5.057 |
| **B** | `sipia_conselhos_tutelares` | 0 | 0 | 0 | 0 | 315 | 177 | 0 |
| **C** | `anatel_conectividade` | 5.571 | 0 | 0 | 0 | 0 | 0 | 27.851 |
| **C** | `ibge_censo2022_detalhado` | 5.570 | 1 | 0 | 0 | 0 | 0 | 11.140 |
| **C** | `ibge_censo2022_extras` | 5.570 | 0 | 0 | 0 | 0 | 0 | 35.969 |
| **C** | `ibge_censo2022_pop` | 319 | 0 | 0 | 0 | 0 | 0 | 1.279 |
| **C** | `ibge_censo2022_renda_setores` | 5.570 | 0 | 0 | 0 | 0 | 0 | 5.570 |
| **C** | `ibge_pib_municipal_5938` | 5.570 | 0 | 0 | 0 | 0 | 0 | 5.570 |
| **C** | `ibge_registro_civil_vital` | 5.570 | 0 | 0 | 0 | 0 | 0 | 128.419 |
| **C** | `inep_ideb_snis_sim` | 5.570 | 1 | 0 | 0 | 0 | 0 | 64.166 |
| **C** | `inpe_bdqueimadas` | 1.832 | 0 | 0 | 0 | 0 | 0 | 58.487 |
| **C** | `ipeadata_indicadores` | 5.570 | 0 | 0 | 0 | 0 | 0 | 226.803 |
| **D** | `camara_deputados_mandatos` | 27 | 0 | 0 | 0 | 0 | 0 | 648 |
| **D** | `senado_federal_mandatos` | 27 | 0 | 0 | 0 | 0 | 0 | 81 |
| **D** | `tse_eleicoes_2022_est_fed` | 0 | 0 | 0 | 0 | 276 | 5.322 | 0 |
| **D** | `tse_eleicoes_2024_municipal` | 0 | 0 | 0 | 0 | 276 | 5.294 | 0 |
| **D** | `tse_eleicoes_2026_est_fed` | 0 | 0 | 0 | 0 | 0 | 5.598 | 0 |
| **E** | `ibge_malhas_bairros_setores` | 1.024 | 0 | 0 | 0 | 0 | 0 | 37.669 |
| **E** | `ibge_malhas_municipais` | 319 | 0 | 0 | 0 | 0 | 0 | 3.075 |
| **F** | `canais_institucionais_verificados` | 27 | 0 | 0 | 0 | 319 | 0 | 81 |
| **F** | `falabr_cgu_ouvidorias` | 1 | 0 | 0 | 0 | 319 | 0 | 8 |
| **Total** | **38 `source_code`s** | **109.202** | **278** | **3** | **1** | **1.505** | **20.854** | **2.435.599** |

### 9.2 Verificação das 6 Regras Estocológicas em `data/capiba_brasil.db`

1. **Regra 1 (Zero Truncamento Silencioso)**: `27.957` registros em `territory_data_provenance` carregam `source_total_records` explícito e **`0`** registros possuem `is_truncated = 1`; CNES Bulk ingeriu `643.594` estabelecimentos sem o teto de 60.
2. **Regra 2 (Semântica Codd de 4 Estados)**: `4.123` municípios vazios em `mapas_culturais` gravados como `source_unavailable` com marcador `"Codd A-mark..."` (nunca `measured_zero`); Distrito Federal marcado como `inapplicable` (`I-mark`) em `siconfi_loa`, `siconfi_rreo` e `siconfi_rgf` (`3` linhas).
3. **Regra 3 (Rastreabilidade Temporal e Base Orçamentária)**: `22.999` linhas em `territory_data_provenance` e `255.837` em `territory_indicators` possuem `reference_period`; `16.690` linhas de proveniência e `65.978` indicadores possuem `is_provisional = 1` (ANATEL 2026-10, Transferências 2026, Registro Civil 2024, RREO/RGF); `budget_execution_loa` distingue `5.614` linhas `loa_authorized` (`RREO`) de `162` linhas `dca_committed`.
4. **Regra 4 (Séries Históricas Multi-Ano)**: `taxa_homicidios_100k` (`1980–2022`, `193.419` linhas), `idhm`/`indice_gini` (`1991–2010`, `16.692` cada), `ideb_anos_iniciais`/`ideb_anos_finais` (`2017–2023`, `42.348`), `tesouro_fpm`/`fundeb` (`2019–2025`, `77.959`), `registro_civil_*` (`2019–2024`, `128.419`) e `taxa_mortalidade_infantil` (`2019–2022`, `16.248`).
5. **Regra 5 (Numeradores e Denominadores Naturais)**: `registro_civil_nascidos_vivos` (`33.419`) armazenado ao lado dos óbitos `<1 ano` (`31.667`) e causas externas (`31.667`); `inep` Anti-Wald preserva `inep_escolas_paralisadas_qtd`, `inep_escolas_extintas_qtd` e `inep_escolas_diferenciadas_qtd`; `cnes` preserva `cnes_leitos_sus`/`uti`/`total` e `cnes_profissionais_sus`/`cnes_equipes_esf`.
6. **Regra 6 (Deduplicação Canônica)**: verificação direta em `territory_indicators` acusa **`0` grupos duplicados** em `(territory_id, metric_key, reference_year)`.

### 9.3 Lacunas e Bloqueios Externos Remanescentes (Sem Bypass)

| Fonte / Escopo | Status Atual | Motivo Verificado |
| :--- | :--- | :--- |
| **TSE (`2020`, `2022`, `2024`, `2026`)** | `source_unavailable` / `connector_pending` (`mandate_territory_votes = 0`) | `cdn.tse.jus.br`, `dadosabertos.tse.jus.br` e `divulgacandcontas.tse.jus.br` bloqueados por **Akamai WAF (`HTTP 403`)**; `repositorio.tse.jus.br` (`502`). Pronta ingestão offline verificada via `sync-tse-dump` quando ZIPs oficiais forem fornecidos localmente. |
| **SIPIA / Conselhos Tutelares (`sipia_conselhos_tutelares`)** | `315` `connector_pending` + `177` `source_unavailable` | `www.sipia.gov.br` em `HTTP 502` e `dados.gov.br` exige `DADOS_GOV_API_KEY` (`HTTP 401`). |
| **PNCP (`pncp_contracts`)** | `317` `source_unavailable` (apenas `Olinda` `ingested` e `Petrolina` `entity_omission_verified`) | API `/api/consulta/v1/contratos` instável com timeouts recorrentes e `429`; cobertura subnacional parcialmente mitigada via captura-recaptura (`tce_pe_contratos`, `tce_sp_despesas`). |
| **Eixo F Municipal (`falabr_cgu_ouvidorias`, `canais_institucionais_verificados`)** | `319` municípios `connector_pending` | Cobertura nacional (`br`) e estadual (`27` UFs) ingerida; descoberta automática de ouvidorias municipais depende de catálogo aberto Fala.BR sem `/signin` (`centralpaineis.cgu.gov.br` requer login). |
| **Outras fontes externas prospectadas e bloqueadas** | Não integradas *(parcialmente resolvidas na Onda 1)* | Na Fase 2 estavam indisponíveis: Querido Diário, S2iD e TCM-BA (integrados na Onda 1 em novos endpoints — ver Seção 10); permanecem fora por indisponibilidade/autenticação: FUNAI GeoServer (`502` CA), INCRA (`502`), ANA HidroWeb (`401`), MDS MI Social (`401`), INEP Taxas de Rendimento (`502`), TCE-MG (`502`). |

---

## 10. Onda 1 — Expansão Nacional, Transparência de Limites & Lakehouse Pós-Onda 1

A **Onda 1** adicionou **15 novos conectores** (em `compras_pgfn_tcu.rs`, `tce_captura.rs`, `ibge_munic_sinisa_s2id.rs`, `eixo_f_ouvidorias.rs` e `ckan_federated.rs`) e evoluiu o `siconfi.rs` (`--all-municipalities` + `/tt/extrato_entregas` do Poder Executivo), mantendo execução serial estrita sobre `data/capiba_brasil.db` seguida de `dedupe-indicators` (`0` duplicatas) e `--sync-lakehouse`.

### 10.1 Fontes Integradas na Onda 1 e Transparência Nacional × Amostra (`--limit`)

| Fonte / Conector | Eixo | `source_code` | Origem Oficial (`HTTP 200` / Streaming) | Flag CLI (Onda 1) | Escopo Executado & Transparência de Limites / Truncamentos |
| :--- | :-: | :--- | :--- | :--- | :--- |
| **CGU Fala.BR e-Ouv (`eixo_f_ouvidorias.rs`)** | **F** | `falabr_cgu_ouvidorias` | `dadosabertos-download.cgu.gov.br/e-Ouv/manifestacoes-ouvidoria.zip` (`195M` em `data/raw/falabr/`) | `--sync-falabr-ouvidorias` | **Nacional (streaming ZIP Zero-PII)**: `9.197.978` linhas lidas filtrando `esfera == "Municipal"` (`821.457` linhas municipais), descartando texto/demografia. `1.789` municípios `ingested` (`+ br = 1.790` `ingested`, `146` `connector_pending`), `52.930` indicadores (`2017–2026`, `5` métricas). |
| **Querido Diário / OKBR (`eixo_f_ouvidorias.rs`)** | **F** | `querido_diario_municipios`, `canais_institucionais_verificados` | `api.queridodiario.org.br/cities` (`154K` em `data/raw/querido_diario/`) | `--sync-querido-diario` | **Nacional**: `5.570` municípios avaliados (`955` `ingested` nível 1 com `564` registros + `4.615` `measured_zero` nível 0), `16.710` indicadores (`3` métricas `2026`). Valida domínios oficiais brasileiros em `canais_institucionais_verificados` (`551` `ingested` + `89` `connector_pending`, `645` registros). |
| **IBGE MUNIC (`ibge_munic_sinisa_s2id.rs`)** | **C** | `ibge_munic_capacidade` | `ftp.ibge.gov.br/Perfil_Municipios/{2023,2024}/Base_de_Dados/Base_MUNIC_*.xlsx` (`44M` em `data/raw/ibge_munic/`) | `--sync-ibge-munic` | **Nacional (9 abas XLSX 2023+2024)**: `5.570` municípios `ingested`, `188.018` indicadores em **`34`** métricas (conselhos, planos, fundos, LAI, LGPD, ouvidoria, TIC, capacidade institucional). |
| **MDR Atlas Digital S2iD (`ibge_munic_sinisa_s2id.rs`)** | **C** | `s2id_atlas_desastres` | `atlasdigital.mdr.gov.br/arquivos/2026/BD_Atlas_1991_2025_v1.1_2026.08.06_Consolidado.csv` (`37M` em `data/raw/s2id/`) | `--sync-atlas-s2id` | **Nacional (`1991–2025`)**: `185.468` linhas lidas, `5.256` municípios `ingested` (`76.190` registros na proveniência, `is_provisional=1` para `2025`), `228.780` indicadores em `4` métricas (`s2id_desastres_registros`, `s2id_desastres_reconhecidos`, `s2id_danos_humanos_diretos`, `s2id_prejuizo_economico_brl`). |
| **Min. Cidades SINISA (`ibge_munic_sinisa_s2id.rs`)** | **C** | `sinisa_saneamento_2023` | `gov.br/cidades/.../sinisa/.../SINISA_{Resultados_Ref2023,ESGOTO_Planilhas_2023_v2,GESTAOMUNICIPAL_Informacoes_2023}` (`36M` em `data/raw/sinisa/`) | `--sync-sinisa` | **Nacional (`2023`)**: `3` arquivos oficiais via GET, `5.247` municípios `ingested`, `32.968` indicadores em `8` métricas de água, hidrometração e esgoto (`sinisa_*`). |
| **MinC SALIC / Lei Rouanet (`ibge_munic_sinisa_s2id.rs`)** | **C** | `salic_rouanet_cultura` | `api.salic.cultura.gov.br/api/v1/projetos` (`1,6M` em `data/raw/salic/`) | `--sync-salic` | **Amostra (`--limit 100`, truncada)**: apenas **`100`** projetos buscados sobre **`source_total_records = 70.035`** (`is_truncated = 1` em todos os **`47`** municípios atingidos), gerando `188` indicadores agregados Zero-PII (`salic_projetos_qtd`, valores solicitado/aprovado/captado `2026`). |
| **ISP-RJ Segurança Pública (`ibge_munic_sinisa_s2id.rs`)** | **C** | `isp_rj_seguranca` | `ispdados.rj.gov.br/Arquivos/BaseMunicipioMensal.csv` (`1,1M` em `data/raw/isp_rj/`) | `--sync-isp-rj` | **Estadual completo (RJ)**: `14.168` linhas mensais consolidadas nos **`92`** municípios do RJ (`ingested`, `reference_period = 2026-01..10`, `is_provisional = 1`), `9.568` indicadores em `8` métricas (`2014–2026`: CVLI, homicídio doloso, feminicídio, estupro, furtos, roubos, letalidade violenta, registros). |
| **CKAN Federado Brasil (`ckan_federated.rs`)** | **F** | `ckan_federado_catalogo` + `17` `ckan_portal_*` | API v3 (`/api/3/action/package_search?rows=0` / `package_list`) em **17 portais** (`aneel`, `capes`, `rj`, `es`, `sp`, `go`, `rs`, `sc`, `mg`, `seade_sp`, `pe`, `pb`, `fortaleza`, `bh`, `sp_mun`, `recife`, `poa`) | `--sync-ckan-catalog` | **17/17 portais ativos (`0` indisponíveis)**: **`5.646`** datasets catalogados (`98K` em `data/raw/ckan/`), `19` indicadores `2026` (`2` agregados nacionais em `br` + `17` por portal). |
| **TCU Certidões Consolidadas (`compras_pgfn_tcu.rs`)** | **A** | `tcu_certidoes_apf` | `certidoes-apf.apps.tcu.gov.br/api/rest/publico/certidoes` (pausa `400ms`) | `--sync-tcu-certidoes` | **Amostra (`--limit 100`, sobre contratadas do DB)**: **`37`** CNPJs consultados (`36` em `tcu_certidoes_consultadas_qtd` + `37` gravados em `contractors.metadata_json`), **`5`** com apontamento `CONSTAM_REGISTROS` (`Portal da Transparência` / CGU), `2` indicadores em `br-pe-olinda` (`2026`). |
| **Compras.gov.br 14.133 (`compras_pgfn_tcu.rs`)** | **A** | `compras_gov_14133` | `dadosabertos.compras.gov.br/modulo-contratacoes/1_consultarContratacoes_PNCP_14133` | `--sync-compras-gov` | **Amostra (`--limit 60`, `year=2025`)**: `60` municípios checados (`46` `ingested`, `14` `measured_zero`), `9.860` contratações lidas, `240` indicadores (`4` métricas). **`8`** municípios com `is_truncated = 1` pelo teto de paginação (`20` págs × `50` = `1.000` itens; ex.: Brasília `1.000/6.910`, Salvador `1.000/2.912`, Manaus `1.000/2.304`). `0` linhas em `public_contracts` porque `niFornecedor` ausente no endpoint impede inventar fornecedores sintéticos. |
| **TCE-RS LicitaCon (`tce_captura.rs`)** | **A** | `tce_rs_contratos` | `dados.tce.rs.gov.br/dados/licitacon/contrato/ano/{2024,2025,2026}.csv.zip` (`374M` em `data/raw/tce_rs/`) | `--sync-tce-rs` | **Estadual completo (RS, `2024–2026`)**: **`497`** municípios RS `ingested`, `340.185` linhas lidas (`304.343` contratos agregados na proveniência municipal), `2.982` indicadores (`2` métricas, `is_provisional=1` para `2026`). |
| **TCE-CE SIM (`tce_captura.rs`)** | **A** | `tce_ce_licitacoes` | `api.tce.ce.gov.br/index.php/sim/1_0/{municipios,licitacoes}.json` | `--sync-tce-ce` | **Estadual CE (`--limit 184`, `year=2024`)**: `184` municípios checados, **`174`** `ingested`, `382.464` licitações lidas, `348` indicadores (`2` métricas). **`76`** municípios marcados com `is_truncated = 1` ao atingir `TCE_CE_MAX_PAGES = 30` × `100` (ex.: Fortaleza `26.970`). |
| **TCM-BA (`tce_captura.rs`)** | **A** | `tcm_ba_captura` | `portaltcm-api.tcm.ba.gov.br/api/{referencia/*,licitacao,despesa}` | `--sync-tcm-ba` | **Amostra (`--limit 60`, `year=2024`)**: **`60`** municípios BA `ingested`, `228.876` registros de licitações e empenhos, `240` indicadores (`4` métricas). |
| **TransfereGov Fundo-a-Fundo & TED (`compras_pgfn_tcu.rs`)** | **A** | `transferegov_fundoafundo_ted` | `api.transferegov.gestao.gov.br/{fundoafundo/programa,ted/programa_beneficiario}` | `--sync-transferegov-extra` | **Amostra (`--limit 100`)**: `100` programas Fundo-a-Fundo + `100` beneficiários TED (`R$ 1.380.267.589,17`), `200` registros em `br`, `9` indicadores (`2019–2026`). |
| **PGFN Dívida Ativa SIDA (`compras_pgfn_tcu.rs`)** | **A** | `pgfn_divida_ativa` | `dadosabertos.pgfn.gov.br/2026_trimestre_03/Dados_abertos_Sistema_SIDA.zip` (`1,4G` em `data/raw/pgfn/`) | `--sync-pgfn-divida` | **Nacional PJ-only (streaming ZIP Zero-PII, `2026-Q3`)**: `49.617.572` linhas varridas, **`19.751.303` linhas PF/CPF integralmente descartadas na leitura**, **`29.866.269` inscrições PJ aceitas** (`R$ 2.839.942.197.752,51` consolidados em `br`). Semi-join cruzou **`11` contratadas** (`contractors`) e **`13.093` OSCs** (`public_facilities`), gravando `5` indicadores. |
| **SICONFI `extrato_entregas` + `--all-municipalities` (`siconfi.rs`)** | **A** | `siconfi_loa`, `siconfi_rreo`, `siconfi_rgf` | `apidatalake.tesouro.gov.br/ords/siconfi/tt/extrato_entregas` + `dca`/`rreo`/`rgf` | `--sync-siconfi --limit 30` *(e `--all-municipalities`)* | **Amostra na rodada (`--limit 30`)**: `30` municípios checados com `0` omissões/indisponibilidades e `274` linhas LOA upserted em `budget_execution_loa`. Na base, `siconfi_loa` soma `318 ingested + 1 inapplicable (DF) = 319` (`2024`). Suporte a `--all-municipalities` e pré-checagem via `/tt/extrato_entregas` (Poder Executivo) habilitado para escalar aos `5.571` municípios. |

---

### 10.2 Lakehouse 5 Camadas Pós-Onda 1 (`data/lakehouse/`)

Após o ciclo completo da Onda 1 (`--sync-lakehouse`), `data/lakehouse/` ocupa **`311M` em disco** (**`1.2G` aparentes**), evoluindo com trajetórias multi-ano (`silver_official_indicators`), `gold_diagnostics` (spot-checks S3*, fracionamento, bunching e Brier/Murphy), coleções vetoriais `v4.parquet` e sanções multi-emissor (`CGU` + `TCU` + `PGFN`) no grafo CSR:

| Camada / Diretório em `data/lakehouse/` | Tamanho (Disco / Aparente) | Pós-Fase 2 | Pós-Onda 1 (Atual) | Observações Verificadas em Disco |
| :--- | :---: | :---: | :---: | :--- |
| **1. Bronze CAS (`bronze/`)** | **`75M`** / **`659M`** | `46 / 76` objetos | **`77 / 115`** objetos CAS SHA-256 | `115` blobs indexados em `bronze/_by_sha256/*.json` cobrindo os 6 eixos (incluindo os novos `source_code`s da Onda 1). |
| **2. Prata & Ouro (`warehouse/capiba/`)** | **`26M`** / **`113M`** | `29.396` Silver / `4` Parquet / `23.517` Gold | **`61.368`** `silver_rows_written` / **`4`** Parquet / **`23.517`** Gold | `silver_official_indicators/latest.parquet` (`652 KB`, catálogo Iceberg `v207`), `silver_territory_indicators/latest.parquet` (`5.6 MB`), `silver_parliamentary_amendments/latest.parquet` (`686 KB`), `gold_territory_stoch_snapshots/latest.parquet` (`1.87 MB` + `latest.json` `16.7 MB`), `silver_budget_loa_siconfi` (`v134`), `silver_contracts_pncp` (`v4`), `silver_qsa_relations` (`v4`). |
| **2b. Diagnósticos Ouro (`gold_diagnostics/latest.json`)** | **`28K`** | — *(adicionado Wave 1C)* | `spot_checks=1`, `splitting_clusters=0`, `bunching_alert=false` | `spot_check_rate_ppm=50000` (`pncp-ct-10404184000109-2-0000102024` em `br-pe-olinda`, `bucket_ppm=48177`), `s3star_brier=null` (0 vistorias `field_audits_s3star` até o momento). |
| **3. Geoespacial (`geo/` + `tiles/`)** | **`12M` + `2.8M`** / **`29M` + `2.8M`** | `42.503` features / `2.897.996 B` | **`42.503`** features / **`2.902.062 B`** | `capiba_br_territories.pmtiles` e espelho `tiles/br.pmtiles` (SHA-256 `2417ef223ce8cdc75efaf9b1169dad836c33ae5ba2b684d22cdfa3715e013a7a`) + `geo/territories_geo.json` (`26.5 MB`). |
| **4. Vetorial + BM25 (`vector/` + `vector_parquet/`)** | **`77M` + `120M`** / **`256M` + `122M`** | `197.381` upserted / `201.504` (`v3.parquet`) | **`222.288`** upserted / **`226.412`** acumulados (**`v4.parquet`**) | `vec_public_documents` (**`173.226`**), `vec_legal_loa_corpus` (**`53.139`**) e `vec_pncp_contracts` (**`47`**); `EmbeddingSpec` `capiba_local_hash/pt_ascii_trigram_v1` (`dims=64`, SHA-256 `f394e7f9...cabe9`). |
| **5. Grafo CSR & Manifesto (`graph.rs`)** | Em RAM *(manifesto dinâmico)* | `54.630` nós (`508dbea2...`) | **`54.646`** nós (`SanctionedBy` CGU+TCU+PGFN) | `manifest_sha256_hex`: **`0d380869e6872cff4ad15e763e4753d4ec1c20c11c25f1b2efc655fb782ec7c4`**. |

---

### 10.3 Estado Consolidado do Banco Pós-Onda 1 (`data/capiba_brasil.db`)

Verificação somente leitura (`sqlite3` Python `mode=ro`) sobre `data/capiba_brasil.db` (**`274M` em disco** / **`1.4G` aparentes**; caches em `data/raw/` somando **`16G`**):

- **Integridade e Schema**: `PRAGMA integrity_check = ok`; `38` tabelas em `sql/schema.sql` (`39` objetos tabela no SQLite contando `sqlite_sequence`, incluindo `osc_rehab_vote_nullifiers` com `0` linhas).
- **Indicadores (`territory_indicators`)**: **`1.312.319`** registros em **`179`** `metric_key`s distintos e **`68`** `source_name`s distintos, com **`0` grupos duplicados** em `(territory_id, metric_key, reference_year)` (`788.844` linhas com `reference_period`; `85.663` com `is_provisional = 1`).
- **Proveniência (`territory_data_provenance`)**: **`156.348`** registros em **`69`** `source_code`s e **`14.077`** territórios (`SUM(records_count) = 34.372.527`):
  - `ingested`: **`129.481`** · `source_unavailable`: **`20.854`** · `measured_zero`: **`4.907`** · `connector_pending`: **`1.102`** · `inapplicable`: **`3`** · `entity_omission_verified`: **`1`**.
  - Rastreabilidade: `47.618` linhas com `source_total_records`, **`131`** linhas com `is_truncated = 1` explícito (`47` em `salic_rouanet_cultura` `100/70.035`, `8` em `compras_gov_14133` teto `1.000`, `76` em `tce_ce_licitacoes` teto `30` págs), `47.907` com `reference_period` e `21.505` com `is_provisional = 1`.
- **Demais Tabelas Povoadas**:
  - `territories`: **`44.256`** · `municipalities_catalog`: **`5.571`** · `authority_units`: **`7.571`** (todos com `official_channels_json` não-vazio) · `authority_territories`: **`7.583`** · `competence_routing_rules`: **`3.160`** · `policy_domains`: **`10`**
  - `public_facilities`: **`615.727`** (`13.093` OSCs enriquecidas com PGFN) · `community_orgs`: **`66.429`**
  - `parliamentary_amendments`: **`47.363`** · `budget_execution_loa`: **`5.776`** (`5.614` `loa_authorized` + `162` `dca_committed`)
  - `contractors`: **`41`** (`37` consultadas no TCU / `5` com `CONSTAM_REGISTROS`; `11` cruzadas na PGFN SIDA) · `contractor_partners_qsa`: **`58`** · `public_contracts`: **`45`**
  - `mandates`: **`1.641`** (`mandate_territory_votes = 0`)
  - `territory_stoch_snapshots`: **`5.571`** (todos os municípios do catálogo)
  - `algedonic_notifications`: **`145.185`** (`145.182` `data_update`, `3` `s3star_silence`) · `audit_ledger`: **`368`** · `ledger_checkpoints`: **`5`**

---

### 10.4 Onda 2A+3A-ETL (Handoffs `DEC-046` & `DEC-055/056/058`, Commits `7e0bf71` & `b697893`)

As rodadas **Onda 2A-ETL** (`7e0bf71`) e **Onda 3A-ETL** (`b697893`) endereçaram correções numéricas/estocológicas de precisão inteira (`i128` sem deriva `f64`, guardas `checked_scale_metric_x10000`, datas ISO e chaveamento `cnpj_root_8`), ampliaram a profundidade fiscal/social nacional via ingestão serial no banco vivo `data/capiba_brasil.db` e atualizaram o Lakehouse para vetores `v5.parquet`.

#### Recibos de Ingestão Serial (Lotes 1 e 2)
- **CAPAG Core + Datalake (`--sync-capag`)**: **`5.571`** municípios checados (`5.466` `ingested`, `102` `measured_zero`) + **`27`** UFs `ingested`, **`163.006`** indicadores upserted (`sha256`: `b7af5a6a0318e2b68829e363126a9ade5bba054138201b1e8df3929b183b4ce7`). Incorpora **9 métricas de estoques fiscais do Tesouro Datalake** (`2021–2025`): `capag_divida_consolidada_brl` (`10.116` linhas, `2024–2025`), `capag_rcl_brl` (`10.972`), `capag_caixa_bruta_nao_vinculada_brl` (`16.030`, `2023–2025`), `capag_caixa_liquida_total_brl` (`16.201`), `capag_restos_a_pagar_proc_brl` (`15.276`), `capag_restos_a_pagar_nao_proc_brl` (`11.144`), `capag_demais_obrigacoes_fin_brl` (`7.750`), `capag_despesas_correntes_brl` (`27.499`, `2021–2025`) e `capag_receitas_correntes_brl` (`27.486`, `2021–2025`).
- **TCE-RS LicitaCon (`--sync-tce-rs --years 2024,2025,2026`)**: **`497/497`** municípios RS `ingested` (`2.982` indicadores, `reference_period = "2024..2026"`, `is_truncated = 0`) + linha agregada estadual **`br-rs`** em `territory_data_provenance`. De **`340.185`** contratos lidos, **`315.328`** foram mapeados aos municípios (recuperando `+10.985` registros de autarquias/fundos/RPPS como DMAE, SAMAE, FASC, IPASEM, FSSS), **`16.318`** classificados como estaduais/consórcios e **`8.539`** não mapeados. Correção preventiva em `tce_ce_licitacoes`: `should_mark_tce_ce_page_truncated` preserva marcação de truncamento em página parcial (`76` `is_truncated=1` / `98` `is_truncated=0`).
- **PGFN Dívida Ativa SIDA (`--sync-pgfn-divida`)**: **`49.617.572`** linhas varridas em streaming (`19.751.303` PF/CPF descartadas, **`29.866.269`** PJ aceitas), consolidando em centavos exatos `i128` (**`R$ 2.839.942.197.752,01`**, `metric_value_x10000 = 28399421977520100`, módulo `100 == 0` — eliminando deriva `f64`). Separa inscrições por papel (`principal` vs `corresponsavel`), grava `vintage_period = "2026-Q3"`, `match_scope` (`cnpj_exact` / `cnpj_root_8`) e `cnpj_root_8` nos **`41`** contratados, elevando os cruzamentos em `contractors` de `11` para **`14`** (mais `13.093` OSCs em `public_facilities`), sem nenhum CPF PII na PGFN.
- **INEP Censo Escolar (`--sync-inep`)**: **`215.545`** escolas lidas, **`162.977`** `public_facilities` upserted (`29.279` matches por bairro), **`5.570`** municípios `ingested` (`1` `measured_zero`) e consolidação de **`inep_matriculas_basica`** (`2024`, escolas ativas) nos **`5.570`** municípios somando **`37.571.090`** matrículas.
- **ANATEL Conectividade (`--sync-anatel`)**: janela dinâmica (`reference_year = 2026`, `reference_period = "2026-10"`, `5.571` registros em `territory_data_provenance`) e criação de **`anatel_sombra_digital_flag`** (`2026`: **`4.968`** com valor `0` e **`602`** municípios em sombra digital com valor `1`).
- **Resultados Oficiais IBGE (`--sync-outcomes-all --online`)**: **`5.571/5.571`** municípios verificados (`119.874` indicadores inseridos + `5.570` registros de renda), gravando `vintage_sha256` em todos os **`5.571`** registros de proveniência (`inep_ideb_snis_sim`) e incorporando **`sinasc_nascidos_vivos`** (`22.284` linhas em `5.571` territórios, `2019–2022`) e **`sim_obitos_infantis`** (`22.284` linhas em `5.571` territórios, `2019–2022`).
- **Vínculo Contratos–Equipamentos & Cauda Pesada (`--link-contract-facilities`)**: `45` contratos varridos contra `249.340` equipamentos indexados (`2` vínculos iniciais em `contract_facilities` em `br-pe-olinda`), backfill de `cnpj_root_8` em `27` registros (`41/41` contratados cobertos) e **`4`** métricas exatas em `i128` para `br-pe-olinda` (`2024`): `contracts_value_median_brl` (`R$ 7.720,00`), `contracts_value_p90_brl` (`R$ 89.310,58`), `contracts_value_p99_brl` (`R$ 3.624.095,88`) e `contracts_max_share_pct` (`49,1339%`).
- **Higiene (`dedupe-indicators`)**: **`0`** grupos duplicados, **`0`** linhas removidas.

#### Estado Auditado Pós-Onda 2A+3A-ETL (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `297M` em disco / `1,5G` aparentes, `PRAGMA integrity_check = ok`)**:
  - `territory_indicators`: **`1.510.505`** linhas (`196` `metric_key`s distintos, `71` `source_name`s distintos, `23.107` territórios; `0` duplicatas em `(territory_id, metric_key, reference_year)` e em `(..., source_name)`; `936.892` com `reference_period`; `133.025` com `is_provisional = 1`).
  - `territory_data_provenance`: **`161.918`** linhas (`70` `source_code`s, `14.077` territórios, `SUM(records_count) = 34.892.334`): **`135.052`** `ingested`, **`20.854`** `source_unavailable`, **`4.906`** `measured_zero`, **`1.102`** `connector_pending`, **`3`** `inapplicable`, **`1`** `entity_omission_verified`; **`131`** linhas com `is_truncated = 1` (`8` `compras_gov_14133`, `47` `salic_rouanet_cultura`, `76` `tce_ce_licitacoes`).
  - Demais tabelas: `territories` (`44.256`), `public_facilities` (`615.727`), `community_orgs` (`66.429`), `parliamentary_amendments` (`47.363`), `budget_execution_loa` (`5.776`: `5.614` `loa_authorized` + `162` `dca_committed`), `public_contracts` (`45`, `start_date` normalizado `2024-03-22`..`2024-12-26`), `contractors` (`41`), `contractor_partners_qsa` (`58`), `contract_facilities` (`2`), `mandates` (`1.641`), `territory_stoch_snapshots` (`5.571`), `algedonic_notifications` (`161.943`), `audit_ledger` (`368`), `ledger_checkpoints` (`5`).
- **Lakehouse 5 Camadas (`data/lakehouse/`, `409M` em disco / `1,7G` aparentes)**:
  - **Bronze CAS (`bronze/`, `123M` / `1,1G`)**: **`187`** objetos CAS SHA-256 (`78` novos na sincronização).
  - **Prata & Ouro (`warehouse/capiba/`, `31M` / `145M`)**: **`55.547`** `silver_rows_written`, `4` arquivos Parquet principais, **`23.517`** snapshots Ouro e `gold_diagnostics/latest.json` com **`spot_checks = 4`** (`spot_check_rate_ppm = 50000`, `splitting_clusters = 0`, `bunching_alert = false`).
  - **Geoespacial (`geo/` `12M`/`29M` + `tiles/` `2,8M`/`2,8M`)**: **`42.503`** features em `capiba_br_territories.pmtiles` / `tiles/br.pmtiles` (`2.902.062 B`, SHA-256 `2417ef223ce8cdc75efaf9b1169dad836c33ae5ba2b684d22cdfa3715e013a7a`).
  - **Vetorial + BM25 (`vector/` `79M`/`262M` + `vector_parquet/` `163M`/`165M`)**: **`227.857`** `vector_chunks_upserted` e **`231.982`** vetores acumulados em **`v5.parquet`** (`vec_public_documents = 178.796`, `vec_legal_loa_corpus = 53.139`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`54.649`** nós; **`manifest_sha256_hex`**: **`cfcaeac63d486ea8e14560fe551c56a361a6c76eea3cd2a8ed53432e05941acd`**.

---

### 10.5 Saneamento Partes II–IV ETL & Expansões (`DEC-050/054/062/066/070/074/078`, Commits `c109aa5`..`72af0d5`)

Rodada serial integral sobre `data/capiba_brasil.db` executada com binário compilado de `HEAD = 72af0d5` (`capiba-etl`), cobrindo **18 comandos principais + 3 complementares** (`--sync-sinisa`, `--sync-siconfi-rreo --limit 30`, `--sync-sipia`) seguidos de `dedupe-indicators` e `--sync-lakehouse`.

#### Recibos de Ingestão Serial (Partes II–IV)
- **CNES Bulk (`--sync-cnes-bulk`)**: `BASE_DE_DADOS_CNES_202610.ZIP` (`sha256`: `cb8d0ebc14a51a2dbfe349bfc0d031dfb3bbc0f7d7bc9a5983438376249b71c8`), `643.594` estabelecimentos, `6.847.406` linhas de carga horária e `1.400.749` equipamentos lidos; **`5.571`** municípios `ingested` (`2026-10`, proveniência `"estabelecimentos públicos/filantrópicos SUS"`), `110.628` `public_facilities` upserted (`112.043` CNES no DB, incluindo `808` Santas Casas) e `66.852` indicadores upserted (`cnes_carga_horaria_amb_h` em `5.570` muns, `cnes_equipes_esf` em `5.571`, `cnes_profissionais_sus` em `5.570`, `cnes_equipamentos_dialise_sus` `2.517`, `cnes_equipamentos_tomografos_sus` `1.249`, `cnes_equipamentos_respiradores_sus` `710`). Invariante `cnes_leitos_uti_sus > cnes_leitos_sus`: **`0`** violações *(nota factual: nesta rodada o arquivo de leitos do bulk retornou `rows_read_leitos = 0`, mantendo `cnes_leitos_* = 0`)*.
- **CGU Sanções (`--sync-cgu-sancoes`)**: `14.632` registros CEIS PJ, `1.836` CNEP PJ, `3.499` CEPIM e `3.990` expulsões CEAF agregadas (`12.361` CNPJs únicos); cruzou **`5`** contratadas (`4` com `cgu_sanctioned=true`/`has_active_sanction=true` e `1` com `cgu_sanctioned=false`/`has_active_sanction=false` preservando histórico suspenso em `cgu_sanctions`) e **`406`** OSCs (`10` marcadas com `cgu_sanctioned` em `public_facilities`), `370` territórios sinalizados.
- **PGFN Dívida Ativa SIDA (`--sync-pgfn-divida`)**: `49.617.572` linhas varridas (`19.751.303` PF/CPF descartadas, `29.866.269` PJ aceitas); cruzou **`14`** contratadas (`11` com `pgfn_sanctions` `cnpj_exact` + `3` com `pgfn_group_root8_exposure` `cnpj_root_8`), `11/11` `data_inscricao` em formato ISO (`0` inválidas), **`0`** vazamentos de CPF PII e **`13.093`** OSCs cruzadas (`530` com metadados PGFN em `public_facilities`), consolidando `R$ 2.839.942.197.752,01` em `br` (`2026-Q3`).
- **Senado Federal (`--sync-senado`)**: **`81`** Senadores ativos em **`27`** UFs (`54` com mandato `2019-02-01..2027-01-31` e `27` com `2023-02-01..2031-01-31`; máximo **`3`** senadores ativos por UF). Mandatos TSE `elected_transition_2027`: **`0`** violações de `status='active'` antes de `term_start` (`0` registros `elected_transition_2027` na base atual).
- **Emendas TransfereGov (`--sync-amendments`) & CGU Emendas (`--sync-cgu-emendas`)**: TransfereGov consultou `5.571` municípios (`5.435` `ingested`, `136` `measured_zero`, `41.683` upserted; `41.817` no DB com `paid_cents = 0` e `R$ 28.583.652.330,08` alocados); CGU Emendas processou `37.728` linhas em `5.424` municípios (`5.546` emendas com `4.105` `paid_cents > 0` somando `R$ 6.389.190.613,25` e `R$ 10.677.882.399,43` alocados, `58.821` indicadores upserted). Série `emendas_cgu_*` distribuída anualmente de **`2014` a `2026`** (`73.575` linhas em `3` métricas, sem colapso em 2026).
- **CGU Fala.BR (`--sync-falabr-ouvidorias`)**: `9.197.978` linhas lidas (`821.457` municipais em `1.789` municípios, `2017–2026`), **`75.352`** indicadores upserted incluindo `falabr_taxa_censura_pct` (`11.211`), `falabr_manifestacoes_abertas` (`11.211`) e `falabr_tempo_medio_resposta_dias` (`8.086`).
- **INPE BDQueimadas (`--sync-inpe`)**: janela `202612` (`58.487` linhas lidas em `5.571` municípios, `12.856` indicadores upserted); **`572`** `ingested` + **`4.999`** `measured_zero`, com **`0`** valores sentinela `-999`.
- **MDR Atlas Digital S2iD (`--sync-atlas-s2id`)**: `185.468` linhas (`1991–2025`, `5.256` municípios), **`351.101`** indicadores upserted incluindo **`s2id_prejuizo_economico_pre_real_nominal`** (`2.444` linhas `1991–1994` gravadas em `2026-12-06`), **`s2id_obitos`** (`51.653`) e `4` métricas **`s2id_cobrade_*`** *(nota factual: persistem `2.444` linhas residuais zeradas de `s2id_prejuizo_economico_brl` `1991–1994` datadas de `2026-12-05`)*.
- **ISP-RJ (`--sync-isp-rj`)**, **IBGE Extras (`--sync-ibge-extras`)**, **Outcomes (`--sync-outcomes-all --online`)**, **Registro Civil (`--sync-registro-civil`)**, **OSCs (`--sync-oscs`)** & **SINISA (`--sync-sinisa`)**: ISP-RJ gravou `8.648` indicadores (`92` muns RJ, `2014–2026`, com `8` séries `*_ytd` parciais para `2026`); IBGE Extras upserted `45.216` indicadores em `7` tabelas (`5.570` muns); Outcomes All upserted `119.874` + `5.570` renda em `5.571` muns; Registro Civil upserted `116.745` (`2019–2024`, `5.570` muns); OSCs indexou `329.345` equipamentos e `65.226` `community_orgs` (`5.566` `ingested` + `5` `measured_zero`); SINISA 2023 upserted `47.721` indicadores (`5.247` muns).
- **IBGE IPCA (`--sync-ipca`)**: série nacional `ibge_sidra_1737` em `br` (`33` anos **`1994–2026`**, `66` indicadores: `ipca_indice_numero` e `ipca_variacao_anual_pct`).
- **SICONFI RREO/RGF (`--sync-siconfi-rreo --limit 30`) & SIPIA (`--sync-sipia`)**: SICONFI `30/30` `ingested` (`1.748` LOA, `1.302` RREO-01, `372` RGF) + `transfers` (`5.569` muns, `94.591` indicadores); SIPIA registrou `5.571` `source_unavailable` (HTTP 502/401).
- **Vínculo Contratos–Equipamentos (`--link-contract-facilities`) & Higiene (`dedupe-indicators`)**: `45` contratos varridos contra `251.600` equipamentos (`2` linhas `ingested` de `contract_facility_links` em `territory_data_provenance`, `contract_facilities = 2`, `4` quantis de cauda); `dedupe-indicators` removeu `3` grupos residuais (`br-pe-recife`), deixando **`0`** duplicatas na auditoria final.

#### Estado Auditado Pós-Partes II–IV (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `326M` em disco / `1,7G` aparentes, `PRAGMA integrity_check = ok`, `39` tabelas contando `sqlite_sequence`)**:
  - `territory_indicators`: **`1.783.896`** linhas (`226` `metric_key`s distintos, `72` `source_name`s distintos, `23.150` territórios; **`0` duplicatas** em `(territory_id, metric_key, reference_year)` e em `(..., source_name)`; `1.159.723` com `reference_period`; `143.000` com `is_provisional = 1`).
  - `territory_data_provenance`: **`174.786`** linhas (`72` `source_code`s, `14.155` territórios, `SUM(records_count) = 34.623.216`): **`133.890`** `ingested`, **`26.248`** `source_unavailable`, **`10.221`** `measured_zero`, **`3.785`** `inapplicable`, **`641`** `connector_pending`, **`1`** `entity_omission_verified`; **`634`** linhas com `is_truncated = 1` (`503` `mapa_oscs_ipea`, `76` `tce_ce_licitacoes`, `47` `salic_rouanet_cultura`, `8` `compras_gov_14133`), `68.572` com `reference_period`, `26.982` com `is_provisional = 1`, `73.854` com `source_total_records`.
  - Demais tabelas: `territories` (`44.256`), `municipalities_catalog` (`5.571`), `authority_units` (`7.571`), `authority_territories` (`7.583`), `competence_routing_rules` (`3.160`), `policy_domains` (`10`), `public_facilities` (`634.876`), `community_orgs` (`66.429`), `parliamentary_amendments` (`47.363`), `budget_execution_loa` (`7.040`: `6.876` `loa_authorized` + `164` `dca_committed`), `public_contracts` (`45`), `contractors` (`41`), `contractor_partners_qsa` (`58`), `contract_facilities` (`2`), `mandates` (`1.642`), `territory_stoch_snapshots` (`5.571`), `algedonic_notifications` (`187.546`), `audit_ledger` (`370`), `ledger_checkpoints` (`7`).
- **Lakehouse 5 Camadas (`data/lakehouse/`, `690M` em disco / `3,2G` aparentes)**:
  - **Bronze CAS (`bronze/`, `263M` / `2,4G`)**: **`236`** objetos CAS SHA-256 (`80` novos na sincronização).
  - **Prata & Ouro (`warehouse/capiba/`, `41M` / `212M`)**: **`62.699`** `silver_rows_written`, `4` arquivos Parquet principais (`silver_official_indicators` `v210`, `silver_budget_loa_siconfi` `v136`, `silver_contracts_pncp` `v5`, `silver_qsa_relations` `v8`), **`23.560`** snapshots Ouro e `gold_diagnostics/latest.json` com **`spot_checks = 4`** (`spot_check_rate_ppm = 50000`, `splitting_clusters = 0`, `bunching_alert = false`, `s3star_brier = null`).
  - **Geoespacial (`geo/` `12M`/`29M` + `tiles/` `2,8M`/`2,8M`)**: **`42.503`** features em `capiba_br_territories.pmtiles` / `tiles/br.pmtiles` (`2.902.062 B`).
  - **Vetorial + BM25 (`vector/` `81M`/`268M` + `vector_parquet/` `293M`/`297M`)**: **`233.318`** `vector_chunks_upserted` e **`237.442`** vetores acumulados em **`v8.parquet`** (`vec_public_documents = 182.992`, `vec_legal_loa_corpus = 54.403`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`54.643`** nós; **`manifest_sha256_hex`**: **`a4f93d5b089519f193037dff8374792ab16cd1ae5ed00967ee88cdc2d89192d9`**.

### 10.6 Cap. 45–46 ETL, Leitos CNES (`rlEstabComplementar`) & Sub-registro Vital (`DEC-082`, `DEC-086`, Commits `4d3dd97`, `4dbd425`)

Rodada serial executada com o binário pré-compilado de `HEAD = 4dbd425` (`capiba-etl`) sobre `data/capiba_brasil.db`, cobrindo **7 conectores remediados** (`--sync-cnes-bulk`, `--sync-ibge-munic`, `--sync-atlas-s2id`, `--sync-salic --limit 100`, `--sync-inpe`, `--sync-registro-civil`, `--link-contract-facilities`) seguidos de `dedupe-indicators` e `--sync-lakehouse`.

#### Recibos de Ingestão Serial (Cap. 45–46)
- **CNES Bulk (`--sync-cnes-bulk`, `rlEstabComplementar`)**: `BASE_DE_DADOS_CNES_202610.ZIP` (`sha256`: `cb8d0ebc14a51a2dbfe349bfc0d031dfb3bbc0f7d7bc9a5983438376249b71c8`), `643.594` estabelecimentos, **`60.995`** linhas de leitos em `rlEstabComplementar`, `6.847.406` linhas de carga horária e `1.400.749` equipamentos lidos; **`5.571`** municípios `ingested` (`2026-10`), `110.634` `public_facilities` upserted (`112.049` CNES no DB: `98.366` municipais, **`6.147`** `community_nonprofit` / `3xxx` Santas Casas SUS, `5.756` estaduais, `1.780` federais) e **`83.565`** indicadores upserted (`15` métricas `cnes_*` em `5.571` muns cada): **`cnes_leitos_sus = 334.715`**, **`cnes_leitos_total = 396.480`**, **`cnes_leitos_uti_sus = 40.308`** (`cnes_leitos_uti = 40.308`), **`cnes_leitos_uti_total = 55.830`**, `cnes_leitos_uti_adulto_sus = 20.893`, `cnes_leitos_uti_neonatal_sus = 4.706` e `cnes_leitos_uti_pediatrico_sus = 3.393`. Invariante `cnes_leitos_uti_sus > cnes_leitos_sus`: **`0`** violações.
- **IBGE MUNIC (`--sync-ibge-munic`)**: `9` abas (`2023–2024`, `sha256`: `886ee6905dfe53d944977990625132a87f9cfdf0f24ccc67ed8906d382f908e9`), **`5.570`** municípios `ingested`, **`220.583`** indicadores upserted (`37` métricas `munic_*`), incluindo `munic_itens_atendidos` (`11.130`), `munic_itens_respondidos` (`11.130`), `munic_itens_em_elaboracao` (`11.130`) e `munic_capacidade_*_pct` filtradas por quórum (`munic_capacidade_institucional_2024_pct`: `5.560`; `munic_capacidade_social_dh_2023_pct`: `5.570`).
- **MDR Atlas S2iD (`--sync-atlas-s2id`)**: `BD_Atlas_1991_2025_v1.1_2026.08.06_Consolidado.csv` (`sha256`: `78f7efd2d853021678ff4af891e938375b9fd0ce77026cbe052a53dae12bf425`), `185.468` linhas, `5.256` municípios (`2.705` `ingested` `is_provisional=0`, `2.551` `ingested` `is_provisional=1`, `315` `measured_zero`), **`391.728`** indicadores upserted (`max_year = 2025`); **`0`** linhas com `reference_year <= 1994` em `s2id_prejuizo_economico_brl` (`54.751` linhas `1995–2025`; `s2id_prejuizo_economico_pre_real_nominal`: `2.444` linhas `1991–1994`) e **`s2id_maior_evento_brl`**: **`47.689`** linhas (`1995–2025`, máximo **`R$ 7.651.464.416,36`** em `br-al-maceio`, `2021`).
- **MinC SALIC (`--sync-salic --limit 100`)**: `100` projetos buscados sobre **`source_total_records = 70.035`** (`is_truncated = true`, `sha256`: `e50dc06664cbdf206599854180e218ca6633292a72298004c4eea9e0630f843e`), `47` municípios atualizados, `188` indicadores `salic_*` (`47` linhas em cada uma das `4` métricas, `100%` com `is_provisional = 1`, `R$ 150.566.040,07` em `salic_valor_solicitado_brl`); proveniência `salic_rouanet_cultura` com `47` `ingested` (`is_truncated = 1`) + `5.524` `source_unavailable` (`is_truncated = 1`).
- **INPE BDQueimadas (`--sync-inpe`)**: janela `202612` (`sha256`: `595719947d896dbee62ff43de2dd9a12de9853e383425b2fc66f04c051727e49`), `58.487` linhas em `5.571` municípios (`572` `ingested` + `4.999` `measured_zero`), **`18.427`** indicadores upserted, incluindo **`focos_queimadas_pico_mensal`** (`5.571` linhas, `is_provisional = 1`, `reference_period = '2026-12'`).
- **Registro Civil × SINASC (`--sync-registro-civil`)**: `2019–2024` (`sha256`: `51c45540dbcf2b2f567de87f5b62a70ce007c6b1ad059176859ae77f60d8fe52`), `5.570` municípios `ingested` (`is_provisional = 1`), **`139.024`** indicadores upserted, incluindo **`registro_civil_cobertura_nascidos_pct`** (`22.279` linhas no recorte `2019–2022`, `is_provisional = 0`).
- **Vínculo Contratos–Equipamentos (`--link-contract-facilities`) & Higiene (`dedupe-indicators`)**: `45` contratos (`br-pe-olinda`, `2024`) varridos contra `251.603` equipamentos (`name_matches = 2`, `43` não vinculados, `contract_facilities = 2`), `4` quantis de cauda (`contracts_value_{median,p90,p99}_brl` e `contracts_max_share_pct` em `2024`, quórum `n = 45 >= 5`, `is_provisional = 0`); `dedupe-indicators` verificou `0` grupos duplicados (`0` removidos).

#### Estado Auditado Pós-Cap. 45–46 (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `336M` em disco / `1,7G` aparentes, `PRAGMA integrity_check = ok`)**:
  - `territory_indicators`: **`1.907.094`** linhas (`235` `metric_key`s distintos, `72` `source_name`s distintos, `23.150` territórios; **`0` duplicatas** em `(territory_id, metric_key, reference_year)` e em `(..., source_name)`; `1.279.064` com `reference_period`; `164.166` com `is_provisional = 1`).
  - `territory_data_provenance`: **`180.310`** linhas (`72` `source_code`s, `14.155` territórios, `SUM(records_count) = 34.655.787`): **`133.890`** `ingested` (`133.256` `is_truncated = 0` + `634` `is_truncated = 1`), **`31.772`** `source_unavailable` (`26.248` `is_truncated = 0` + `5.524` `is_truncated = 1`), **`10.221`** `measured_zero`, **`3.785`** `inapplicable`, **`641`** `connector_pending`, **`1`** `entity_omission_verified`; **`6.158`** linhas com `is_truncated = 1` (`5.571` `salic_rouanet_cultura`, `503` `mapa_oscs_ipea`, `76` `tce_ce_licitacoes`, `8` `compras_gov_14133`), `74.143` com `reference_period`, `32.600` com `is_provisional = 1`, `84.949` com `source_total_records`.
  - Demais tabelas auditadas: `public_facilities` (`634.882`), `parliamentary_amendments` (`47.363`), `contractors` (`41`), `mandates` (`1.642`), `public_contracts` (`45`), `contract_facilities` (`2`).
- **Lakehouse 5 Camadas (`data/lakehouse/`, `793M` em disco / `3,8G` aparentes)**:
  - **Bronze CAS (`bronze/`, `318M` / `2,9G`)**: **`245`** objetos CAS SHA-256 (`80` escritos na sincronização).
  - **Prata & Ouro (`warehouse/capiba/`, `44M` / `242M`)**: **`55.614`** `silver_rows_written`, `4` arquivos Parquet principais, **`23.560`** snapshots Ouro e `gold_diagnostics/latest.json` com `spot_checks = 4`, `splitting_clusters = 0`.
  - **Geoespacial (`geo/` `12M`/`29M` + `tiles/` `2,8M`/`2,8M`)**: **`42.503`** features em `capiba_br_territories.pmtiles` / `tiles/br.pmtiles` (`2.902.062 B`).
  - **Vetorial + BM25 (`vector/` `81M`/`268M` + `vector_parquet/` `337M`/`342M`)**: **`233.317`** `vector_chunks_upserted` e **`237.442`** vetores acumulados em **`v9.parquet`** (`vec_public_documents = 182.992`, `vec_legal_loa_corpus = 54.403`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`54.643`** nós; **`manifest_sha256_hex`**: **`3eae73f638aac781bf5a6113f6f4f3a600cfaa0b4cd8755523d7fe725f6ef861`**.

---

### 10.7 Onda 5A ETL — 19 Regressões Caps. 47–50 & Parte V Fase 5A (Commits `fe4accf`, `03864e0`)

Rodada estritamente serial de baixo impacto (`nice -n 19 ionice -c3`, `sleep 1` entre comandos e guarda contínua `MemAvailable >= 3.072 MiB`, observando `13.641–16.961 MiB` livres) executada em `2026-12-06` com o binário pré-verificado `capiba-etl` (`03864e0`) sobre `data/capiba_brasil.db`, cobrindo **20 etapas sequenciais** (`18` conectores + `dedupe-indicators` + `--sync-lakehouse`), todas concluídas com **`rc = 0`**.

#### Recibos de Ingestão Serial (Onda 5A — 20/20 `rc = 0`)
- **CNES Bulk (`--sync-cnes-bulk`, `145s`)**: `BASE_DE_DADOS_CNES_202610.ZIP` (`sha256`: `cb8d0ebc14a51a2dbfe349bfc0d031dfb3bbc0f7d7bc9a5983438376249b71c8`), `643.594` estabelecimentos, `60.995` linhas de leitos, `6.847.406` cargas horárias e `1.400.749` equipamentos lidos; **`5.571`** municípios `ingested`, **`110.634`** `public_facilities` upserted (`112.038` CNES API Oficial no DB: `60.192` `ubs` + `6` Recife, `7.576` `hospital_or_upa` + `3` SES-PE, `3.795` `caps` + `2` Recife, `40.475` `other`; esferas CNES: `98.358` municipal, `6.147` `community_nonprofit`/Santas Casas `3xxx`, `5.753` estadual, `1.780` federal) e **`83.565`** indicadores upserted (`cnes_leitos_sus = 334.715`, `cnes_leitos_uti_sus = 40.308`, `cnes_leitos_uti_total = 55.830`, **`0` violações** `cnes_leitos_uti_sus > cnes_leitos_sus` em `5.571` pares). Unidades de Saúde Indígena (`71`/`72` → `ubs`, `61`/`62` → `hospital_or_upa`, com `362` Polos Base, `43` CASAIs e `771` unidades indígenas identificáveis por nome) e prioridade física `CO_MUNICIPIO` sobre `CO_MUNICIPIO_GESTOR` (`349` registros de fallback anotados em `metadata_json` com `resolved_via_gestor_fallback=true` e `gestor_location_divergence=true`).
- **Tesouro CAPAG (`--sync-capag`, `12s`)**: `capag-municipios-posicao-2026-set-1.xlsx` (`sha256`: `b7af5a6a0318e2b68829e363126a9ade5bba0541382f929b183b4ce7` / `b7af5a6a0318e2b68829e363126a9ade5bba054138201b1e8df3929b183b4ce7`), `5.571` municípios checados (`5.466` `ingested`, **`0` `measured_zero`**) + `27` UFs, **`167.753`** indicadores upserted. `capag_nota_score` (`4.747` linhas `2026`) contém exclusivamente notas válidas `40000` (`A`: `1.455`), `30000` (`B`: `1.089`), `20000` (`C`: `2.184`) e `10000` (`D`: `19`) — **zero** `"Ausente"` mapeado como `4.0`; novo indicador **`capag_plus_flag`** (`4.747` linhas `2026`: `4.369` com `0` e **`378`** com `10000` / selo `+`); proveniência `tesouro_capag_2026`: **`5.493` `ingested`** + **`102` `source_unavailable`** (`0` `measured_zero`), mais `tesouro_capag_datalake = 5.569 ingested`.
- **CGU Emendas (`--sync-cgu-emendas`, `6s`)**: `EmendasParlamentares.zip` (`sha256`: `b64374bac39a74c75d758a1147ec9c942ae90b1f2d218b862781f39823a87c31`), `37.728` linhas em `5.424` municípios, `5.546` emendas e **`62.949`** indicadores upserted: além da série geral `emendas_cgu_{count,empenhado_brl,pago_brl}` (`24.525` linhas cada, `2014–2026`), isola as Transferências Especiais ("emendas PIX") em **`emendas_cgu_transf_especial_{count,empenhado_brl,pago_brl}`** (**`1.376` linhas cada**, `4.128` no total, distribuídas em **`2020–2026`**: `72` em 2020, `212` em 2021, `273` em 2022, `391` em 2023, `219` em 2024, `90` em 2025 e `119` em 2026, somando `1.591` emendas PIX, `R$ 2.569.452.549,39` empenhados e `R$ 2.431.665.216,01` pagos).
- **CGU Sanções (`--sync-cgu-sancoes`, `2s`)**: `sha256` `77d0db75e5476f203e96f60c3d6c75719a004acf7f7df8a5a701c82520166d6d`, `14.632` CEIS PJ, `1.836` CNEP PJ, `3.499` CEPIM e `3.990` expulsões CEAF (`12.361` CNPJs únicos, `5` contratadas e **`440`** equipamentos/OSCs cruzados em **`382`** territórios); CEAF com **`reference_year = 2026` dinâmico** (`15` linhas de proveniência `cgu_ceaf_expulsoes`: `br` + `14` UFs; `cgu_ceaf_expulsoes_total`, `cgu_ceaf_expulsoes_federal_total` e `cgu_ceaf_expulsoes_uf_total`).
- **INEP Censo Escolar (`--sync-inep`, `96s`) & IBGE Extras (`--sync-ibge-extras`, `31s`)**: INEP (`sha256`: `ae29d81d45ddecef59e11eda39788cbfd30dfa1cc71be9d29f23051fc2d640db`) leu `215.545` registros e gravou `162.977` equipamentos (`5.570` `ingested` + `1` `measured_zero`, `29.279` matches de bairro) com `ProvenanceMeta` completa (`source_total_records`, `is_truncated = 0`, `is_provisional = 0` e contagem explícita de escolas sem `QT_MAT_BAS`); IBGE Extras (`sha256`: `5c21f03ab692de61fa1c14e09692ab9dda2b22cfea7fcc109a9d278aa90cb71f`) sincronizou `7` tabelas em `5.570` municípios (`45.216` indicadores) preenchendo `ProvenanceMeta` integral (`source_total_records = 8`, `is_truncated = 0`, `reference_period = "2022"`, `is_provisional = 0`).
- **IBGE MUNIC (`--sync-ibge-munic`, `17s`), SINISA (`--sync-sinisa`, `3s`) & Atlas S2iD (`--sync-atlas-s2id`, `18s`)**: MUNIC (`220.583` indicadores em `5.570` muns); SINISA (`47.721` indicadores em `5.247` muns, `sha256`: `210d7036ec1ac1d3005d98e7a5bac5cd1e356ede0e51a8c1d339487e2cd416aa`); Atlas S2iD (`185.468` linhas, `5.256` muns, **`448.916`** indicadores upserted, adicionando **`s2id_atraso_registro_medio_dias`** em **`57.188`** linhas `1991–2025` e separando **`s2id_cobrade_nao_classificado_registros`** — `0` linhas não classificadas no CSV consolidado `2026.08.06`, onde todos os `76.190` registros caíram em `climatologico = 34.740`, `hidrologico = 22.337`, `meteorologico = 6.178` e `outros = 1.623`).
- **INPE BDQueimadas (`--sync-inpe`, `5s`)**: janela `202612` (`sha256`: `595719947d896dbee62ff43de2dd9a12de9853e383425b2fc66f04c051727e49`), `58.487` linhas em `5.571` municípios, **`23.809`** indicadores upserted: `focos_queimadas_mes` (`5.571`, `2.673` focos `AQUA_M-T`), `focos_queimadas_pico_mensal` (`5.571`), `focos_queimadas_multisat_mes` (`5.571`, `58.487` focos) e **3 novas faixas auxiliares multi-satélite** (`queimadas_frp_multisat_total_mw = 1.820`, `queimadas_multisat_max_dias_sem_chuva = 1.763`, `queimadas_risco_fogo_multisat_medio = 1.824`, todas `is_provisional = 1`). Na proveniência `inpe_bdqueimadas` (`572` `ingested` + `4.999` `measured_zero`), `detail` discrimina explicitamente **`data_provenance=observed`** (**`4.311`** municípios) vs **`data_provenance=missing_sensor_outage`** (**`1.260`** municípios com `0` focos na passagem `AQUA_M-T` mas focos multi-satélite ativos preservados).
- **Outcomes (`--sync-outcomes-all --online`, `44s`), Registro Civil (`--sync-registro-civil`, `7s`), ANATEL (`--sync-anatel`, `34s`), Querido Diário (`--sync-querido-diario`, `2s`), CKAN (`--sync-ckan-catalog`, `0s`) & IPCA (`--sync-ipca`, `0s`)**: Outcomes (`114.304` indicadores + `5.570` renda em `5.571` muns); Registro Civil (`139.024` indicadores `2019–2024`); ANATEL (`33.421` indicadores `2026-10` em `5.571` muns, `sha256`: `eb685db0620248585d5fe7178cf1f580fb779b570fe64a444d612cbd553a1284`, avaliando `is_provisional` separadamente para `fixa` `2026` e `movel` `2026_2S` — ambos `1` por pertencerem ao ano corrente `2026`); Querido Diário (`5.570` muns, `16.710` indicadores, `sha256`: `c441e4a53034715c6521a48c6f128401df6a1c880b0a40d68543fe0809a2a5b5`, reclassificando nível `0` de `measured_zero` para **`4.615` `connector_pending`** ao lado de **`955` `ingested`**, com `524` domínios oficiais validados via `Url::parse` e `230` canais mesclados); CKAN (`17/17` portais `ingested`, `5.646` datasets, `19` indicadores); IPCA (`33` anos `1994–2026`, `66` indicadores, `sha256`: `adb948d97d537e4e26114caac43658bdc37dc79c8afb554918fa15fd4ae13e90`).
- **SICONFI RREO/RGF (`--sync-siconfi-rreo --limit 30`, `429s`) & Compras.gov.br 14.133 (`--sync-compras-gov --limit 30`, `263s`)**: SICONFI verificou `30/30` municípios `ingested` (`1.757` linhas LOA, `1.674` RREO-01, `373` RGF e `94.591` transferências em `5.569` muns), populando **`siconfi_retificacoes_count`** (**`186` linhas** `2019–2025`, `0..10` retificações), **`siconfi_atraso_entrega_dias`** (**`186` linhas** `2019–2025`, `0..1.036` dias) e **`siconfi_rreo_despesa_paga_brl`** (**`209` linhas**); Compras 14.133 (`2025`) checou `30` municípios (`26` `ingested` + `4` `measured_zero`, `5.646` contratações lidas, `120` indicadores; acumulado no DB: `60` municípios em `4` métricas `compras_gov_14133_*`, `46` `ingested` + `14` `measured_zero`, `9.860` dispensas / `9.860` contratações retornadas com classificador `is_compras_gov_dispensa` baseado em `modalidade_nome` / código `8`).
- **Higiene (`dedupe-indicators`, `16s`)**: removeu **`14.875`** linhas duplicadas geradas pela re-execução online de `outcomes_all`, restabelecendo **`0` grupos duplicados** em `(territory_id, metric_key, reference_year)` e em `(territory_id, metric_key, reference_year, source_name)`.

#### Estado Auditado Pós-Onda 5A (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `345M` em disco / `1,8G` aparentes, `PRAGMA integrity_check = ok`)**:
  - `territory_indicators`: **`1.986.192`** linhas (**`246`** `metric_key`s distintos, `71` `source_name`s distintos, `23.157` territórios; **`0` duplicatas** em 3-tupla e 4-tupla; `1.347.826` com `reference_period`; `172.167` com `is_provisional = 1`).
  - `territory_data_provenance`: **`180.329`** linhas (`72` `source_code`s, `14.156` territórios, `SUM(records_count) = 34.635.444`): **`133.909`** `ingested`, **`31.874`** `source_unavailable`, **`5.504`** `measured_zero`, **`5.256`** `connector_pending`, **`3.785`** `inapplicable`, **`1`** `entity_omission_verified`; **`6.158`** linhas com `is_truncated = 1` (`5.571` `salic_rouanet_cultura`, `503` `mapa_oscs_ipea`, `76` `tce_ce_licitacoes`, `8` `compras_gov_14133`), `79.713` com `reference_period`, `32.597` com `is_provisional = 1`, `96.090` com `source_total_records`.
  - Demais tabelas auditadas: `public_facilities` (**`634.882`**), `parliamentary_amendments` (**`47.363`**), `mandates` (**`1.642`**), `budget_execution_loa` (**`7.177`**).
- **Lakehouse 5 Camadas (`data/lakehouse/`, `902M` em disco / `4,4G` aparentes)**:
  - **Bronze CAS (`bronze/`, `378M` em disco)**: **`294`** objetos CAS SHA-256 totais (`80` objetos escritos na sincronização).
  - **Prata & Ouro (`warehouse/capiba/`, `49M` em disco)**: **`62.837`** `silver_rows_written`, `4` arquivos Parquet principais (`silver_territory_indicators/latest.parquet` `9,16 MB`, `gold_territory_stoch_snapshots/latest.parquet` `1,99 MB`, `silver_parliamentary_amendments/latest.parquet` `686 KB`, `silver_official_indicators/latest.parquet` `630 KB`), **`23.560`** snapshots Ouro e `gold_diagnostics/latest.json` com `spot_checks = 2`, `splitting_clusters = 0`, `bunching_alert = false`.
  - **Geoespacial (`geo/` `12M` + `tiles/` `2,8M`)**: **`42.503`** features em `capiba_br_territories.pmtiles` / `tiles/br.pmtiles` (`2.902.062 B`).
  - **Vetorial + BM25 (`vector/` `81M` + `vector_parquet/` `381M`)**: **`228.757`** `vector_chunks_upserted` e **`237.598`** vetores acumulados em **`v10.parquet`** (`dataset_version = 10`: `vec_public_documents = 183.011`, `vec_legal_loa_corpus = 54.540`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`54.643`** nós; **`manifest_sha256_hex`**: **`35532bbf7c814207ab9e2fbb884ca5c59c7f113c1b3d5ae595120893a1081668`**.

---

### 10.8 Onda 5B-1 ETL — Parte V Fase 5B (6 Fontes Oficiais Live, Commits `efc95f5`, `b530585`, `db7a151`, `4410f8a`)

Verificação escopada (`cargo clippy -p capiba-etl --all-targets --no-deps -- -D warnings` com `0` avisos, `--lib`: `166 passed / 0 failed`, `--bin capiba-etl`: `4 passed / 0 failed`, build `release`) e rodada estritamente serial em cgroup v2 (`DEC-007`: `CPUQuota=150%`, `MemoryHigh=3G`, `MemoryMax=4G`, `IOWeight=10`, `nice -n 19 ionice -c 3`) executada em `2026-12-07` sobre `data/capiba_brasil.db` (**`8/8` etapas com `rc = 0`**).

#### Recibos de Ingestão Serial (Onda 5B-1 — 8/8 `rc = 0`)
- **Tesouro CAPAG Ranking ICF (`--sync-capag`)**: `capag-municipios-posicao-2026-set-1.xlsx` (`sha256`: `b7af5a6a0318e2b68829e363126a9ade5bba054138201b1e8df3929b183b4ce7`), `5.571` municípios checados (`5.568` `ingested`, `0` `measured_zero`) + `27` UFs (`178.943` indicadores upserted). Extrai o Ranking ICF lateral **`siconfi_icf_grade_ordinal`** (`ScaleKind::Ordinal`, `1..5` em **`5.595`** entes: `A=50000` em `621`, `B=40000` em `2.763`, `C=30000` em `1.537`, `D=20000` em `537`, `E=10000` em `137`) e **`siconfi_icf_sem_nota_flag`** (`0` em `5.595` linhas).
- **IBGE Biomas Municipais 2024 (`--sync-biomas`, `13s`)**: `Bioma_Predominante_por_Municipio_2024.csv` (`sha256`: `192dfa72717b541a6dc9963ec12ba6d71df5e3c597c4247c2ac28ee51c4c75d5`), `5.572` linhas lidas e **`5.570`** municípios `ingested` em `ibge_biomas_2024` (**`5.570`** indicadores `ibge_bioma_predominante_code`: `1=Amazônia` `503`, `2=Caatinga` `1.095`, `3=Cerrado` `1.062`, `4=Mata Atlântica` `2.741`, `5=Pampa` `160`, `6=Pantanal` `9`).
- **InfoDengue / Fiocruz (`--sync-infodengue --limit 60`, `37s`)**: janela `2025..=2026`, `60/60` municípios `ingested` (`0` `measured_zero`, `0` `source_unavailable`, **`600`** indicadores upserted em `5` métricas × `2` anos com separação entre `infodengue_casos_observados` bruto e nowcast `infodengue_casos_est{,_min,_max}`, alerta ordinal `infodengue_nivel_alerta` `10000..20000` e `is_provisional = 0` em `2025` vs `is_provisional = 1` em `2026`). *(Obs.: ajuste posterior `[P1]` registrado em `handoff-etl-parte7.md` para agregar pico/acumulado anual sem reduzir à última semana provisória).*
- **CGU Fala.BR e-SIC / LAI (`--sync-falabr-lai`, `16s`)**: `Arquivos_csv_{2025,2026}.zip` (`sha256`: `877739b254fcbcd429857d2caf663f7d3ba03fb7c290420677fffa18926debaa`), **`160.868`** linhas lidas em streaming Zero-PII (`0` municipais, `160.868` federais), `1` território (`br`) `ingested` em `falabr_cgu_lai` (**`8`** indicadores upserted: `lai_pedidos_total`, `lai_taxa_atendimento_pct`, `lai_tempo_medio_resposta_dias` e `lai_negativas_sigilo_pct` em `2025` `is_provisional=0` e `2026` `is_provisional=1`).
- **Querido Diário `/gazettes` Bronze CAS (`--sync-qd-gazettes --limit 30`, `3m16s`)**: `1` município `ingested` + `29` `source_unavailable` em `querido_diario_gazettes`, armazenando **`5` objetos Bronze CAS (`1.925 B`)** com limite explícito de `5` itens / `65.536 B`.
- **SICONFI `RREO-07` & `RGF-05` (`--sync-siconfi-rreo --limit 30`, `9m04s`)**: `2019–2025`, `30/30` municípios RREO e `30/30` RGF `ingested`, `1.940` linhas LOA, `2.286` indicadores RREO, `1.022` RGF e `94.591` transferências (`5.569` muns), populando no banco **`siconfi_rreo07_rp_proc_pagar_brl`** (`203` + `5` provisórios = `208`), **`siconfi_rreo07_rp_nao_proc_pagar_brl`** (`203` + `5` provisórios = `208`), **`siconfi_rgf05_caixa_bruta_brl`** (`203`), **`siconfi_rgf05_obrigacoes_fin_brl`** (`204`) e **`siconfi_rgf05_caixa_liquida_brl`** (`204`).
- **Higiene (`dedupe-indicators`, `11s`) & Lakehouse (`--sync-lakehouse`, `2m21s`)**: **`0`** grupos duplicados (`0` removidos) e materialização completa em `v11.parquet`.

#### Estado Auditado Pós-Onda 5B-1 (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `349M` em disco / `1,8G` aparentes, `PRAGMA integrity_check = ok`)**:
  - `territory_indicators`: **`2.004.637`** linhas (**`263`** `metric_key`s distintos, **`0` duplicatas** em `(territory_id, metric_key, reference_year, reference_period)`).
  - `territory_data_provenance`: **`185.990`** linhas (**`76`** `source_code`s distintos).
  - Demais tabelas auditadas: `public_facilities` (**`634.882`**), `budget_execution_loa` (**`7.177`**).
- **Lakehouse 5 Camadas (`data/lakehouse/`, `1010M` em disco)**:
  - **Bronze CAS (`bronze/`)**: **`310`** objetos manifestados (`84` escritos na sincronização; `930` arquivos em `data/lakehouse/bronze/`).
  - **Prata & Ouro (`warehouse/capiba/`)**: **`62.795`** `silver_rows_written`, `4` arquivos Parquet principais, **`23.560`** snapshots Ouro (`spot_checks_count = 2`, `splitting_clusters_count = 0`).
  - **Geoespacial (`geo/` + `tiles/`)**: **`42.503`** features em `capiba_br_territories.pmtiles` / `tiles/br.pmtiles` (`2.902.062 B`).
  - **Vetorial + BM25 (`vector/` + `vector_parquet/`)**: **`234.491`** `vector_chunks_upserted`, **`243.230`** vetores indexados em **`v11.parquet`** (`dataset_version = 11`: `vec_public_documents = 188.643`, `vec_legal_loa_corpus = 54.540`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`54.643`** nós; **`manifest_sha256_hex`**: **`9a39f547053f26540871e89dc350ca757562c27b549130f3772e4e5869bc27fd`**.

---

### 10.9 Onda 6A ETL — 8 Correções `[P1]` da Parte VI, Fix `SICONFI DCA-AB` & Desbloqueio `TSE NO_PROXY` (Commit `484df7d`)

Verificação escopada (`cargo clippy -p capiba-etl --all-targets --no-deps -- -D warnings` com `0` avisos, `--lib`: `168 passed / 0 failed`, `--bin capiba-etl`: `4 passed / 0 failed`, build `release`) e reingestão estritamente serial em cgroup v2 (`DEC-007`) executada em `2026-12-07` sobre `data/capiba_brasil.db` (**`9/9` comandos CLI concluídos com `rc = 0`**).

#### Correções Aplicadas & Recibos de Ingestão Serial (Onda 6A — `9/9` `rc = 0`)
- **CGU Sanções (`--sync-cgu-sancoes`, `cgu_sancoes.rs`)**: iterador multi-CSV ignorando `README`/não-CSV e `__MACOSX/`, trava contra `measured_zero` em dump parcial online e reconciliação de flags obsoletas (`cgu_sanctioned`/`has_active_sanction`) em contratadas e OSCs reabilitadas (`14.632` CEIS PJ, `1.836` CNEP PJ, `3.499` CEPIM, `3.990` CEAF, `382` territórios sinalizados).
- **CGU Fala.BR e-Ouv (`--sync-falabr-ouvidorias`, `eixo_f_ouvidorias.rs`, `43s`)**: removido fallback silencioso para `municipio_manifestacao` + contabilização explícita de `unattributed_municipal_rows` (`9.197.978` linhas lidas, `821.457` municipais em `1.789` municípios `ingested`, `unattributed_municipal_rows = 0`).
- **Vínculo Contratos–Equipamentos (`--link-contract-facilities`, `contract_links.rs`)**: checagem `is_truncated = 1` em `pncp_contracts`, `tce_*` e `tcm_*`, supressão MNAR/quórum de cauda (`max_share` `>= 5`, `P90` `>= 10`, `P99` `>= 100`) com `DELETE` residual (`br-pe-olinda` `2024`: `3` métricas preservadas, `contracts_value_p99_brl` removido para `n = 45 < 100`).
- **PNCP & Compras 14.133 (`pncp.rs` + `compras_pgfn_tcu.rs`, `--sync-compras-gov --limit 15 --years 2025`, `2m58s`)**: classificador `classify_policy_domain` e `infer_domain_brief` por token/fronteira de palavra (neutralizando `"mao de obra"` e protegendo `"subs*"`, `"upa*"`, `"sus*"`, `"suas"`, `"obra"`, `"guarda"`, `"Hospital da Criança"`), soma em centavos `i128` sem `i64::MAX` silencioso e `modalities_failed > 0` impedindo `measured_zero` (`14` muns `ingested`, `1` `measured_zero`, `3.333` contratações, `60` indicadores).
- **SICONFI (`--sync-siconfi-rreo --limit 15 --years 2024`, `siconfi.rs`, `25s`)**: helper local `normalize_siconfi_header` preservando `'º'` (`U+00BA`) / `'ª'` nos cabeçalhos RGF (`rgf_dcl_rcl_pct` = `745` linhas, `rgf_despesa_pessoal_rcl_pct` = `748`) + `parse_siconfi_f64` para valores stringificados + correção do filtro de coluna (`31/12/{year}`) e códigos (`P1.1.1.0.0.00.00`, `P1.1.0.0.00.00`, `P2.1.0.0.00.00`) em `parse_siconfi_dca_ab_metrics`, **desbloqueando `siconfi_dca_*` de `0` para `15` municípios em `2024`** (`siconfi_dca_caixa_equivalentes_brl`, `siconfi_dca_ativo_circulante_brl`, `siconfi_dca_passivo_circulante_brl`).
- **TCE-SP (`--sync-tce-sp --limit 10 --years 2025`, `tce_captura.rs`, `1m03s`)**: `parse_tce_sp_despesas -> Result<(usize, i128), String>`, `INDICATOR_UPSERT_SQL` atualizando `is_provisional` em conflito e supressão de `negative_annual_net`; na rodada viva `/municipios` devolveu `HTTP 502` tratado honestamente como `source_unavailable` (`rc = 0`, sem gravar zeros falsos).
- **TSE Eixo D (`NO_PROXY=cdn.tse.jus.br ... --sync-tse --years 2024 --uf PE`, `tse.rs`, `22s`)**: preservado `public_contracts.updated_at` contra envenenamento S3\* + função idempotente `repair_tse_polluted_contract_updated_at_tx` + `source_total_records` municipal + `checked_cents_to_x10000` *skip-with-warning*; contorno `NO_PROXY=cdn.tse.jus.br` venceu o bloqueio `HTTP 403` da Akamai no proxy MITM, ingerindo **`11.001` mandatos reais** e **`10.808` registros de votação** (`21.809` registros em **`184` municípios de PE**, `sha256` `3c64bad8...` / `2c2e977e...`).
- **Higiene (`dedupe-indicators`, `12s`) & Lakehouse (`--sync-lakehouse`, `3m00s`)**: **`0`** duplicatas e materialização completa em **`v12.parquet`**.

#### Estado Auditado Pós-Onda 6A (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `353M` em disco, `PRAGMA integrity_check = ok`)**:
  - `territory_indicators`: **`2.004.681`** linhas (**`265`** `metric_key`s distintos, **`0` duplicatas**).
  - `territory_data_provenance`: **`185.990`** linhas (**`76`** `source_code`s distintos).
  - Demais tabelas auditadas: `public_facilities` (**`634.882`**), **`mandates` (`12.643` — `+11.001` TSE PE 2024)**, `budget_execution_loa` (**`7.177`**).
- **Lakehouse 5 Camadas (`data/lakehouse/`, `1,1G` em disco)**:
  - **Bronze CAS (`bronze/`)**: **`323`** objetos manifestados (`84` escritos na sincronização).
  - **Prata & Ouro (`warehouse/capiba/`)**: **`62.797`** `silver_rows_written`, **`23.560`** snapshots Ouro (`spot_checks_count = 2`, `splitting_clusters_count = 0`).
  - **Geoespacial (`geo/` + `tiles/`)**: **`42.503`** features (`2.902.062 B`).
  - **Vetorial + BM25 (`vector/` + `vector_parquet/`)**: **`234.859`** `vector_chunks_upserted`, **`243.598`** vetores em **`v12.parquet`** (`dataset_version = 12`: `vec_public_documents = 189.011`, `vec_legal_loa_corpus = 54.540`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`65.644`** nós (**`+11.001`** nós TSE); **`manifest_sha256_hex`**: **`030fa15f880a10758c50200dcac5f7fc9b2bed5e2f13d6fbce12c9d1d3c8da54`**.

---

### 10.10 Onda 5B-2 + Onda 6B-1 ETL — STN CAUC, ANA SNISB, SICONFI RREO-02 Subfunções, IBGE MUNIC Conselhos & TSE 2024 Nacional (Commit `dea1247`)

Verificação escopada (`cargo clippy -p capiba-etl --all-targets --no-deps -- -D warnings` com `0` avisos, `--lib`: `173 passed / 0 failed`, `--bin capiba-etl`: `4 passed / 0 failed`, build `release`) e ingestão estritamente serial em cgroup v2 (`DEC-007`) executada em `2026-12-07` sobre `data/capiba_brasil.db` (**`7/7` comandos CLI concluídos com `rc = 0`**).

#### Conectores Entregues & Recibos de Ingestão Serial (Lote 1 — `7/7` `rc = 0`)
- **STN / Tesouro Nacional — CAUC (`--sync-cauc`, `cauc.rs`, `11s`)**: download CKAN do CSV nacional (`relatorio-situacao-de-varios-entes---municipios---uf-todas---abrangencia-1.csv`, `sha256` `034b7c3c...`), snapshot `2026-12-04`, `28` colunas de exigências (`1.1..5.7`) com classificação estrita em 4 estados Codd (regular / irregular `"!"` / suspenso ou liminar / sem ocorrência), persistindo **`44.552` indicadores** em **`5.569` municípios** (`stn_cauc`: `5.569` `ingested`; `15.873` exigências irregulares, `0` suspensas por liminar): `cauc_adimplencia_pct` (`25,0..100,0`), `cauc_{requisitos_avaliados,regular,irregular,suspenso_liminar}_count` e bandeiras laterais `cauc_{siope,siops,crp_rpps}_regular_flag`.
- **ANA — SNISB Barragens (`--sync-snisb`, `ana_snisb.rs`, `30s`)**: paginação integral sobre o ArcGIS MapServer oficial (`portal1.snirh.gov.br`, `resultOffset`, `exceededTransferLimit`), carregando **`28.059 / 28.059` barragens** (`is_truncated = false`, `payload_sha256` `82069c29...`, `unmatched_dams = 23` fora do cadastro municipal) e gravando **`26.979` indicadores** em **`3.568` municípios com barragens (`ingested` / `3.569` registros)** + **`2.003` municípios com `0` medido honesto (`measured_zero`)** quando `!is_truncated`: `snisb_barragens_total` (`5.571` territórios, `0..331`), `snisb_barragens_{pnsb,cri_alto,dpa_alto,sem_psb_pnsb,sem_pae_dpa_alto,autuadas}_count` (`3.568` municípios).
- **IBGE MUNIC Conselhos Deliberativos & Reuniões 12m (`--sync-ibge-munic`, `ibge_munic_sinisa_s2id.rs`, `29s`)**: reprocessamento integral das `9` abas `2023/2024` (`241.811` indicadores em `5.570` municípios), corrigindo leitura de decimais `.0` do Excel (`4.0 -> 4`) e emitindo `munic_conselhos_deliberativos_count`, `munic_conselhos_ativos_12m_count` e `munic_conselhos_reunioes_12m_total` (`5.562` municípios em `2023` [até `710` reuniões] e `1.514` em `2024` [até `96` reuniões]).
- **SICONFI RREO Anexo 02 por Subfunção (`--sync-siconfi-rreo --limit 15 --years 2024`, `siconfi.rs`, `23s`)**: `15/15` municípios `ingested` (`283` indicadores RREO + `27.769` transferências) com extração das despesas liquidadas exceto intra-orçamentárias por subfunção-chave (`siconfi_subfunc_301_atencao_basica_brl`: `15`, `siconfi_subfunc_302_assist_hospitalar_brl`: `15`, `siconfi_subfunc_361_ensino_fundamental_brl`: `15`, `siconfi_subfunc_365_educacao_infantil_brl`: `15`, `siconfi_subfunc_511_saneamento_rural_brl`: `1`, `siconfi_subfunc_512_saneamento_urbano_brl`: `12`).
- **TSE Eleições 2024 Nacional (`NO_PROXY=cdn.tse.jus.br ... --sync-tse --years 2024`, `tse.rs`, `2m47s`)**: leitura dos `463.935` candidatos e `716.988` linhas de votação mun/zona das **27 UFs**, ingerindo **`304.821` mandatos** e **`298.844` registros em `mandate_territory_votes`** através de **`5.554` municípios `ingested`** (+ `17` entes `source_unavailable`, incluindo `br`, `br-df-brasilia` sem eleição municipal ordinária, `br-pe-fernando-de-noronha` e municípios recém-criados/extemporâneos).
- **Higiene (`dedupe-indicators`, `12s`) & Lakehouse (`--sync-lakehouse`, `4m13s`)**: **`0` duplicatas** e materialização completa em **`v13.parquet`**.

#### Estado Auditado Pós-Onda 5B-2 + 6B-1 (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `473M` em disco, `PRAGMA integrity_check = ok`)**:
  - `territory_indicators`: **`2.097.513`** linhas (**`289`** `metric_key`s distintos, **`0` duplicatas**).
  - `territory_data_provenance`: **`197.132`** linhas (**`78`** `source_code`s distintos).
  - `mandates`: **`306.463`** linhas (`304.821` em `2024` + `648` em `2022` + `994` anteriores/legislaturas sem ano explícito); `mandate_territory_votes`: **`298.844`** linhas.
- **Lakehouse 5 Camadas (`data/lakehouse/`, `1,3G` em disco)**:
  - **Bronze CAS (`bronze/`)**: **`333`** objetos totais (**`86`** escritos na sincronização).
  - **Prata & Ouro (`warehouse/capiba/`)**: **`62.797`** `silver_rows_written`, `4` Parquet principais, **`23.560`** snapshots Ouro (`spot_checks_count = 2`, `splitting_clusters_count = 0`).
  - **Geoespacial (`geo/` + `tiles/`)**: **`42.503`** features (`2.902.062 B`).
  - **Vetorial + BM25 (`vector/` + `vector_parquet/`)**: **`256.740`** `vector_chunks_upserted`, **`265.479`** registros indexados em **`v13.parquet`** (`dataset_version = 13`: `vec_public_documents = 210.892`, `vec_legal_loa_corpus = 54.540`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`359.464`** nós; **`manifest_sha256_hex`**: **`dcce6ab2e05a96c59e58576d28a64958989a5a13d583f23b30dc2d3f96157194`**.

---

### 10.11 Onda 5B-2 + Onda 6B-2 ETL — ANEEL DEC/FEC, MTE Lista Suja Zero-PII, INEP TDI/Rendimento/IED & OpenDataSUS SRAG (Commit `a2ee5dd`)

Verificação escopada (`cargo clippy -p capiba-etl --all-targets --no-deps -- -D warnings` com `0` avisos, `--lib`: `181 passed / 0 failed`, `--bin capiba-etl`: `4 passed / 0 failed`, build `release`) e ingestão estritamente serial em cgroup v2 (`DEC-007`) executada em `2026-12-07` sobre `data/capiba_brasil.db` (**`6/6` comandos CLI concluídos com `rc = 0`**).

#### Conectores Entregues & Recibos de Ingestão Serial (Lote 2 — `6/6` `rc = 0`)
- **MTE — Lista Suja do Trabalho Escravo (`--sync-mte-lista-suja`, `mte_lista_suja.rs`)**: download do CSV oficial (`sha256` `35570bb4...`), `503` linhas (`165` PJ com CNPJ completo / `338` PF integralmente anonimizadas **sem persistir `Empregador` nem CPF** — Zero-PII), gerando **`906` indicadores** em **`302` municípios `ingested`** (`mte_lista_suja_empregadores_total`: `1..21`, `mte_lista_suja_empregadores_pj`: `0..17`, `mte_lista_suja_trabalhadores_resgatados`: `1..139`, corte `2026-10-06`). Como `69` endereços rurais não casaram município (`> 10%`), a guarda estocástica manteve os **`5.269`** demais municípios como `source_unavailable` (zero falsos `measured_zero`).
- **INEP / MEC — Indicadores Educacionais (`NO_PROXY=download.inep.gov.br ... --sync-inep-indicadores`, `inep_indicadores.rs`, `2m09s`)**: verificação TLS estrita com o certificado intermediário oficial RNP ICPEdu / GlobalSign (`rnpicpedugr46ovtlsca2025.crt`, `SHA-256` fixado `e10747d4da7bab09cba9952f019d3534cb9fba070bf13d8791b1699cd2ff59dd`, zero bypass TLS) + leitor streaming de `.xlsx` (`stream_xlsx_first_sheet_rows` em blocos de `64 KiB`), carregando **`4/4` pacotes** (`TDI_2024`, `tx_rend_2023`, `tx_rend_2024`, `IED_2024`, `is_truncated = false`, `sha256` combinado `16adb068...`) em **`5.570` municípios `ingested`** (+ `1` `source_unavailable`) e **`89.060` indicadores** (`inep_tdi_{ef,em}_pct`, `inep_taxa_{aprovacao,reprovacao,abandono}_{ef,em}_pct`, `inep_ied_esforco_alto_{ef,em}_pct`, selo diagnóstico lateral anti-Campbell fora de `s_epi_ppm`).
- **ANEEL — Continuidade Elétrica DEC/FEC (`--sync-aneel-decfec`, `aneel_decfec.rs`, `52s`)**: streaming de **`8.797.337` linhas** do ZIP `2020–2029` (`sha256` `a83e9ee0...`) × `indqual-municipio.csv` (`15.162` conjuntos mapeados) × `limite.csv`, filtrando estritamente `SigIndicador IN ('DEC', 'FEC')` para `2023–2025`, persistindo **`100.008` indicadores** em **`5.557` municípios `ingested`** (`aneel_dec_horas` `2,12..381,14h`, `aneel_fec_interrupcoes` `1,10..269,76`, `aneel_dec_limite_horas`, `aneel_fec_limite_interrupcoes`, `aneel_dec_violacao_flag`, `aneel_conjuntos_count`) + `14` `source_unavailable`.
- **OpenDataSUS / SIVEP-Gripe — SRAG Bitemporal (`--sync-srag`, `srag_datasus.rs`, `59s`)**: streaming S3 direto de `INFLUD24-26-06-2025.csv` (`267.984` linhas, `is_provisional = false`, `sha256` `03ed2ca3...`) e `INFLUD25-01-12-2025.csv` (`309.502` linhas, `is_provisional = true`, `sha256` `4a7328e5...`) atribuídos estritamente por município de residência (`CO_MUN_RES`, Zero-PII), gravando **`57.858` indicadores** em **`5.417` municípios `ingested`** + **`154` `measured_zero`** (`5.571/5.571` cobertos), com guarda `n >= 5` em `srag_taxa_letalidade_pct` (`6.779` linhas / `3.940` muns) e atraso médio `(DT_NOTIFIC - DT_SIN_PRI)` em `srag_atraso_notificacao_medio_dias` (`0,0..153,5` dias).
- **Higiene (`dedupe-indicators`, `13s`) & Lakehouse (`--sync-lakehouse`, `4m10s`)**: **`0` duplicatas** e materialização completa em **`v14.parquet`**.

#### Estado Auditado Pós-Onda 5B-2 + 6B-2 (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `497M` em disco, `PRAGMA integrity_check = ok`)**:
  - `territory_indicators`: **`2.345.345`** linhas (**`314`** `metric_key`s distintos, **`0` duplicatas**).
  - `territory_data_provenance`: **`219.416`** linhas (**`82`** `source_code`s distintos).
  - `mandates`: **`306.463`** linhas; `mandate_territory_votes`: **`298.844`** linhas.
- **Lakehouse 5 Camadas (`data/lakehouse/`, `1,4G` em disco)**:
  - **Bronze CAS (`bronze/`)**: **`338`** objetos totais (**`90`** escritos na sincronização).
  - **Prata & Ouro (`warehouse/capiba/`)**: **`55.620`** `silver_rows_written`, `4` Parquet principais, **`23.560`** snapshots Ouro (`spot_checks_count = 2`, `splitting_clusters_count = 0`).
  - **Geoespacial (`geo/` + `tiles/`)**: **`42.503`** features (`2.902.062 B`).
  - **Vetorial + BM25 (`vector/` + `vector_parquet/`)**: **`273.740`** `vector_chunks_upserted`, **`282.479`** registros indexados em **`v14.parquet`** (`dataset_version = 14`: `vec_public_documents = 227.892`, `vec_legal_loa_corpus = 54.540`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`359.464`** nós; **`manifest_sha256_hex`**: **`4cf6b77d8a287398e1f70fe272e1c18112483e6b241120883e7c5181b408f76e`**.

---

### 10.12 Onda 7A ETL — 13 Correções Fase 7A + CNES SAMU 192 (Commit `42ee226`)

Verificação escopada (`cargo clippy -p capiba-etl --all-targets --no-deps -- -D warnings` com `0` avisos, `--lib`: `193 passed / 0 failed`, `--bin capiba-etl`: `4 passed / 0 failed`, build `release`) e re-ingestão alvo estritamente serial em cgroup v2 (`DEC-007`) executada em `2026-12-07` sobre `data/capiba_brasil.db` (**`12/12` etapas concluídas com `rc = 0`**).

#### Correções & Recibos de Re-Ingestão Serial (`12/12` `rc = 0`)
- **IBGE Censo 2022 Tabela 9514 — Longevidade & Razão de Dependência (`--sync-ibge-9514`, `ibge.rs`)**: 2ª chamada nacional `N6[all]` (`IBGE_9514_SENIOR_URL`, categorias `100362, 93096..93098, 49108..49109, 60040..60041, 6653`), gravando **`22.280` indicadores** em **`5.570` municípios `ingested`** (`populacao_65_mais`: `5.570` linhas `113..1.416.641 hab`; `razao_dependencia_demografica_pct`: `5.570` linhas `14,46..108,03%` com guarda `pop_15_64 > 0`).
- **IBGE Registro Civil (`--sync-registro-civil`, `registro_civil.rs`)**: separação entre zero estrutural `"-"` (`Some(0.0)`) em colunas de contagem SIDRA (`2609`/`2684`) e sigilo/indisponibilidade (`".."`, `"..."`, `"X"`), gravando **`139.587` indicadores** em **`5.570` municípios**.
- **MDR Atlas S2iD (`--sync-atlas-s2id`, `ibge_munic_sinisa_s2id.rs`)**: whitelist estrita de reconhecimento oficial (`reconhec` / `homolog`), excluindo `"Registro"` de `s2id_desastres_reconhecidos` e segregando `s2id_decretos_nao_reconhecidos` (`57.195` linhas) e `s2id_decretos_em_analise` (`57.195` linhas), totalizando **`563.306` indicadores** em **`5.256` municípios** (`185.468` linhas lidas).
- **CGU / Fala.BR LAI (`--sync-falabr-lai`, `eixo_f_ouvidorias.rs`)**: **`16` indicadores** (`2025–2026`, `160.868` linhas federais em `br`), adicionando `lai_pedidos_abertos`, `lai_taxa_censura_pct`, `lai_pedidos_acima_30d` (`7.249` e `7.407` pedidos) e `lai_tempo_p90_resposta_dias` (`30,0` dias, quórum estrito `n >= 10`).
- **CGU Sanções (`--sync-cgu-sancoes`, `cgu_sancoes.rs`)**: preservação da chave exata de 14 dígitos em `cgu_sanctioned`, adição/reconciliação segregada de exposição econômica de grupo (`cgu_group_root8_exposure`, sem poluir `cgu_sanctioned`) e preservação imutável de `public_facilities.updated_at` (`382` territórios sinalizados, `14.632` CEIS + `1.836` CNEP + `3.499` CEPIM + `3.990` CEAF).
- **INPE BDQueimadas (`--sync-inpe`, `ipea_inpe.rs`)**: séries monotônicas anuais (`MAX`) `queimadas_risco_fogo_pico_anual` (`570` linhas) e `queimadas_risco_fogo_multisat_pico_anual` (`1.824` linhas) com trava `[0.0, 1.0]` (`58.487` linhas, `26.203` indicadores em `5.571` territórios).
- **ANATEL Conectividade (`--sync-anatel`, `anatel.rs`)**: retenção por município do último mês observado `(yr, mes)` no formato longo sem descarte de retardatários (`33.421` indicadores em `5.571` municípios, `2026-10`).
- **InfoDengue Fiocruz (`--sync-infodengue --limit 60`, `infodengue.rs`)**: quarentena de intervalos invertidos (`casos_est_min > casos_est_max`) e adição de `infodengue_casos_observados_anual` (`120` linhas) e `infodengue_nivel_alerta_pico_anual` (`120` linhas `1..4`), totalizando **`840` indicadores** (`60/60` municípios, `0` falhas).
- **CNES / DataSUS Bulk + SAMU 192 (`--sync-cnes-bulk`, `cnes.rs`, `BASE_DE_DADOS_CNES_202610.ZIP`)**: pré-varredura segregada (leitos/equipamentos SUS vs carga horária SUS), resgate restrito de **`23.253`** estabelecimentos privados conveniados ao SUS (`CONCLA 2xxx`, excluindo `249.101` sem vínculo SUS, `tp_unidade == 22` e `ubs`; gravados sob `managing_sphere = 'community_nonprofit'` conforme `CHECK` de `sql/schema.sql` com marcador `"cnes_sphere_detail": "private_sus_contracted"` e `"private_sus_contracted": true` em `metadata_json`), salting efêmero SHA-256 `u128` anti-sentinela (`0000...`, `9999...`, `NAO INFORMADO`), `cnes_carga_horaria_outros_h` (`5.571`), `cnes_carga_horaria_sus_total_h` (`5.571`), `cnes_horas_sus_por_profissional_local` (`5.570`, quórum `prof >= 10`) e unidades SAMU 192 (`cnes_samu_unidades_sediadas` `tp=42`, `cnes_samu_centrais_regulacao` `tp=76`), totalizando **`133.887` estabelecimentos** e **`116.990` indicadores** em `5.571` territórios (`362.769` leitos SUS, `44.149` UTI SUS / `69.555` UTI total).
- **Compras.gov.br Lei 14.133 & PNCP (`--sync-compras-gov --limit 15 --years 2025`, `compras_pgfn_tcu.rs`, `pncp.rs`)**: chave determinística fallback `(orgao_cnpj, ano, seq)` quando `numeroControlePNCP` ausente, valores `i128` para `compras_gov_14133_dispensas_valor_brl` (`11` linhas), `compras_gov_14133_inexigibilidades_qtd` (`11`) e `compras_gov_14133_inexigibilidades_valor_brl` (`11`), extração de `amparoLegal` + flag `art_75_viii_emergencial` em `pncp.rs` (e poda `§4.2 [C4]` mantida em `compras_pgfn_tcu.rs`; `77` indicadores em `15` muns).
- **Ajustes estruturais adicionais no código (sem necessidade de re-ingestão imediata nesta janela)**: `facility_geo.rs` (`facilities_missing_coords`, `facilities_invalid_coords` e remoção de sobrescrita de `public_facilities.updated_at`), `suas.rs` (fim da coerção para `"CRAS"` -> `"PENDING_CLASSIFICATION"`/`"other"`) e `amendments.rs` (propagação de `is_complete &= ob_complete` nas ordens bancárias TransfereGov).
- **Higiene (`dedupe-indicators`) & Lakehouse (`--sync-lakehouse`)**: **`0` duplicatas** e materialização completa em **`v15.parquet`**.

#### Estado Auditado Pós-Onda 7A (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `514M` em disco, `PRAGMA integrity_check = ok`)**:
  - `territory_indicators`: **`2.507.582`** linhas (**`335`** `metric_key`s distintos, **`0` duplicatas**).
  - `territory_data_provenance`: **`219.431`** linhas (**`82`** `source_code`s distintos).
  - `mandates`: **`306.463`** linhas; `mandate_territory_votes`: **`298.844`** linhas.
  - `public_facilities`: **`658.036`** linhas (**`23.253`** com `metadata_json."private_sus_contracted" = true`).
- **Lakehouse 5 Camadas (`data/lakehouse/`, `1,5G` em disco)**:
  - **Bronze CAS (`bronze/`)**: **`359`** objetos totais (**`90`** escritos na sincronização).
  - **Prata & Ouro (`warehouse/capiba/`)**: **`55.620`** `silver_rows_written`, `4` Parquet principais, **`23.560`** snapshots Ouro (`spot_checks_count = 2`, `splitting_clusters_count = 0`).
  - **Geoespacial (`geo/` + `tiles/`)**: **`42.503`** features (`2.902.062 B`).
  - **Vetorial + BM25 (`vector/` + `vector_parquet/`)**: **`273.751`** `vector_chunks_upserted`, **`282.490`** registros indexados em **`v15.parquet`** (`dataset_version = 15`: `vec_public_documents = 227.903`, `vec_legal_loa_corpus = 54.540`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`359.464`** nós; **`manifest_sha256_hex`**: **`973568cbac19605e71b6291e24129fd27cc3c4e4a638fd727540cd4b41e88dd2`**.

---

### 10.13 Onda 7B-1 ETL — STN SADIPEM/PVL, IBGE SIDRA 9856/5457/6852 & IBGE MUNIC Recursos Humanos (Commits `4722062` & `c039f12`)

Verificação escopada (`cargo clippy -p capiba-etl --all-targets --no-deps -- -A clippy::collapsible_if -D warnings` com `0` avisos no escopo da Onda 7B-1 — tolerando apenas 4 avisos externos pré-existentes do WIP `zip 9.9.0`; `--lib`: `196 passed / 1 failed` [falha pré-existente isolada em `corpus_bundle::tests::export_corpus_bundle_excludes_runtime_signals_and_pii_tables` do commit `038728a`], `--bin capiba-etl`: `3 passed / 1 failed` [falha pré-existente isolada em `apply_corpus_bundle_cli_path_cryptographically_rejects_unsigned_bundle_when_trusted_pk_configured` em `export_corpus_bundle` do commit `038728a`]; todos os testes de `sadipem_pvl`, `ibge_sidra_7b` e `ibge_munic_sinisa_s2id` aprovados; build `release`) e ingestão estritamente serial em cgroup v2 (`DEC-007`) executada em `2026-12-07` sobre `data/capiba_brasil.db` (**`5/5` etapas concluídas com `rc = 0`**).

#### Conectores Entregues & Recibos de Ingestão Serial (`5/5` `rc = 0`)
- **STN / Tesouro Transparente — SADIPEM / PVL (`--sync-sadipem-pvl`, `sadipem_pvl.rs`, `12s`)**: paginação integral sobre `apidatalake.tesouro.gov.br/ords/sadipem/tt/pvl` (`6` páginas, `26.848` pleitos lidos, `25.513` municipais casados, `is_truncated = false`, `sha256` `05953393...`), gravando **`108.786` indicadores** em **`4.214` municípios `ingested` + `1.357` `measured_zero`** (`2002–2026`): `sadipem_pvl_deferidos_{qtd,valor_brl}` (até `13` pleitos / `R$ 5,97 bi`), `sadipem_pvl_indeferidos_arquivados_{qtd,valor_brl}` (até `5` pleitos / `R$ 2,50 bi`), `sadipem_pvl_em_analise_qtd` e `sadipem_pvl_com_garantia_uniao_qtd` (`18.131` linhas por métrica).
- **IBGE SIDRA Fase 7B (`--sync-ibge-sidra-7b`, `ibge_sidra_7b.rs`, `105.222` indicadores totais)**:
  - **Censo 2022 Tabela `9856` (`ibge_censo2022_domicilios_coletivos`)**: `N6[all]` (`sha256` `e3daf67c...`), **`22.280` indicadores** em **`4.956` municípios `ingested` + `614` `measured_zero`** (`5.570/5.570` municípios cobertos): `censo2022_domicilios_{coletivos,improvisados}_count` (`0..31.013` e `0..8.671`) e `censo2022_moradores_domicilios_{coletivos,improvisados}` (`0..35.222` e `0..21.620`).
  - **PAM `2023–2025` Tabela `5457` (`ibge_pam_perda_agricola`)**: `N6[all]` (`sha256` `0e22c9ec...`), **`49.564` indicadores** em **`5.519` municípios `ingested` + `45` `inapplicable`**: `pam_area_plantada_ha`, `pam_area_colhida_ha` (`0..1.217.806 ha`) e `pam_perda_fisica_agricola_pct` (`0..100%`, `16.520` linhas).
  - **Censo Agropecuário 2017 Tabela `6852` (`ibge_censo_agro2017_agrotoxicos`)**: coleta retomável em lotes `N6[...]` de `50` municípios (`0` falhas, `sha256` combinado `ccae09b6...`), **`33.378` indicadores** em **`5.563` municípios `ingested` + `8` `inapplicable`** (`5.571/5.571` cobertos): `censo_agro2017_estabelecimentos_{total,agrotoxicos,orientacao_tecnica}`, `censo_agro2017_agrotoxicos_com_orientacao`, `censo_agro2017_uso_agrotoxicos_pct` (`0..100%`) e `censo_agro2017_orientacao_tecnica_pct` (`0..100%`).
- **IBGE MUNIC `2023/2024` — Módulo Recursos Humanos (`--sync-ibge-munic`, `ibge_munic_sinisa_s2id.rs`, `20s`)**: extração adicional da aba `"Recursos humanos"` em `Base_MUNIC_2023.xlsx` (`MREH0111..0116`, `MREH0311..0316`) e `Base_MUNIC_2024_20251107.xlsx` (`MREH011..016`, `MREH031..036`), gerando **`323.025` indicadores totais** em `5.570` municípios e adicionando `11` métricas `munic_rh_*` (`direta_{estatutarios,clt,comissionados,sem_vinculo,total,precarios_pct}` em `5.569–5.570` municípios / `11.107–11.121` linhas e `indireta_{estatutarios,clt,comissionados,sem_vinculo,total}` em `1.573–1.574` municípios / `2.904–2.906` linhas).
- **Higiene (`dedupe-indicators`, `15s`) & Lakehouse (`--sync-lakehouse`, `5m56s`)**: **`0` duplicatas** e materialização completa em **`v16.parquet`**.

#### Estado Auditado Pós-Onda 7B-1 (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `544M` em disco, `PRAGMA integrity_check = ok`)**:
  - `territory_indicators`: **`2.802.804`** linhas (**`365`** `metric_key`s distintos, **`0` duplicatas**).
  - `territory_data_provenance`: **`241.707`** linhas (**`86`** `source_code`s distintos).
  - `mandates`: **`306.463`** linhas; `mandate_territory_votes`: **`298.844`** linhas; `public_facilities`: **`658.036`** linhas.
- **Lakehouse 5 Camadas (`data/lakehouse/`, `1,7G` em disco)**:
  - **Bronze CAS (`bronze/`)**: **`365`** objetos totais (**`94`** escritos na sincronização).
  - **Prata & Ouro (`warehouse/capiba/`)**: **`55.620`** `silver_rows_written`, **`2.802.804`** linhas em `silver_territory_indicators/latest.parquet`, **`23.560`** snapshots Ouro (`spot_checks_count = 2`, `splitting_clusters_count = 0`).
  - **Geoespacial (`geo/` + `tiles/`)**: **`42.503`** features (`3.070.488 B`).
  - **Vetorial + BM25 (`vector/` + `vector_parquet/`)**: **`295.974`** `vector_chunks_upserted`, **`304.713`** registros indexados em **`v16.parquet`** (`dataset_version = 16`: `vec_public_documents = 250.126`, `vec_legal_loa_corpus = 54.540`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`359.464`** nós; **`manifest_sha256_hex`**: **`ca4c6fb012eba6893d0301300bf14fe2b2bdd098abc5b62f5b8de9e4a8fcab32`**.

---

### 10.14 Onda 7B-2 ETL — INEP Docentes/Gestão 2024 (`AFD/ATU/ICG/IRD`), IBGE MUNIC Riscos/Consórcios & `REGIC 2018` + Padronização de Nomes em Inglês (`acfac78` & `32fd612`)

Verificação escopada (`cargo clippy -p capiba-etl --all-targets --no-deps -- -D warnings` com `0` avisos, `cargo check -p capiba-api` limpo, `--lib -- --skip corpus_bundle::tests::export_corpus_bundle_excludes_runtime_signals_and_pii_tables`: `199 passed / 0 failed` [1 teste externo pré-existente de `corpus_bundle` filtrado em função de regressão do commit `038728a`], build `release`) e ingestão estritamente serial em cgroup v2 (`DEC-007`) executada em `2026-12-07` sobre `data/capiba_brasil.db` (**`4/4` etapas concluídas com `rc = 0`**). Adicionalmente, o commit `32fd612` padronizou os `15` nomes de arquivos em português/`_7b` e cabeçalhos `//!` de `crates/capiba-etl/src/` para inglês (`neighborhood_match.rs`, `chamber_deputies.rs`, `cgu_amendments.rs`, `cgu_sanctions.rs`, `procurement_pgfn_tcu.rs`, `ombudsman_transparency.rs`, `ibge_biomes.rs`, `ibge_neighborhood_geometries.rs`, `ibge_sidra_housing_agro.rs`, `inep_education_indicators.rs`, `cultural_maps.rs`, `mte_forced_labor_registry.rs`, `civil_registry.rs`, `federal_senate.rs`, `state_audit_courts.rs`), preservando integralmente `source_code`, `metric_key`, flags CLI e caches existentes.

#### Conectores Entregues & Recibos de Ingestão Serial (`4/4` `rc = 0`)
- **INEP / MEC — Docentes & Gestão Escolar Municipal (`--sync-inep-teacher-management`, `inep_teacher_management.rs`, `1m08s`)**: download TLS estrito com `NO_PROXY=download.inep.gov.br` e CA intermediário RNP ICPEdu (`SHA-256 = e10747d4...`) dos `4/4` arquivos agregados estritamente por município (`is_truncated = false`, `payload_sha256 = 09387d9c...`, proibido nível escola), filtrando `NO_CATEGORIA == "Total"` e `NO_DEPENDENCIA == "Municipal"`, gravando **`115.052` indicadores** em **`5.568` municípios `ingested`** (`+ 3` `source_unavailable`):
  - `ATU 2024` fatiado por etapa (anti-Simpson, unit `alunos/turma`): `inep_atu_creche` (`5.451` muns, `3,0..82,0`), `inep_atu_pre_escola` (`5.566`, `4,9..31,5`), `inep_atu_ef_anos_iniciais` (`5.558`, `3,1..32,5`), `inep_atu_ef_anos_finais` (`3.872`, `2,0..43,7`).
  - `AFD 2024` (`ScaleKind::Ordinal`, `0..100%`, sem média sintética): `inep_afd_inf_grupo{1,5}_pct` (`5.567` muns) e `inep_afd_ef_grupo{1..5}_pct` (`5.559` muns).
  - `ICG 2024` (`ScaleKind::Ordinal`, `0..100%`): `inep_icg_nivel{1..6}_pct` (`5.568` muns).
  - `IRD 2024` (`ScaleKind::Ordinal`, `0..100%`): `inep_ird_{baixa,media_baixa,media_alta,alta}_pct` (`5.567` muns).
- **IBGE `MUNIC 2020`, `MUNIC 2019` & `REGIC 2018` (`--sync-ibge-regic-risk-consortia`, `ibge_regic_risk_consortia.rs`, `45s`, `149.879` indicadores totais)**:
  - **MUNIC `2020` Gestão de Riscos / COMPDEC (`ibge_munic_2020_risk_management`)**: `Base_MUNIC_2020.xlsx` (`sha256 = 8b89371d...`), **`62.659` indicadores** em **`5.465` municípios `ingested` + `106` `source_unavailable`**: `12` flags individuais Codd binárias (`munic_grd_{compdec_exists,nudec_exists,plano_reducao_riscos,mapeamento_enchentes,plano_contingencia_enchentes,alerta_antecipado_enchentes,mapeamento_escorregamentos,plano_contingencia_escorregamentos,alerta_antecipado_escorregamentos,plano_contingencia_seca,alerta_antecipado_compdec,recursos_loa_defesa_civil}`, sem média de Stevens).
  - **MUNIC `2019` Articulação Interinstitucional / Consórcios (`ibge_munic_2019_consortia`)**: `Base_MUNIC_2019_20210817.xlsx` (`sha256 = a8ca1e21...`), **`44.536` indicadores** em **`5.567` municípios `ingested` + `4` `source_unavailable`**: `8` flags binárias individuais de consórcio intermunicipal (`munic_consorcio_{educacao,saude,assistencia,meio_ambiente,transporte,saneamento,aguas,residuos}_intermun`).
  - **IBGE `REGIC 2018` (`ibge_regic_2018`)**: pareamento estrutural `REGIC2018_Municipios_Hierarquia_e_regiao.xlsx` + `REGIC2018_Cidades_v2.xlsx` via `codcid` (`sha256 = 0ba3305f...`), **`42.684` indicadores** em **`5.570` municípios `ingested`**: `regic2018_arranjo_populacional_flag` (`5.570`), `regic2018_atracao_geral_idx` (`5.570`, `0..4.515.193,84`), `regic2018_saude_{baixa_media,alta_complexidade}_atracao_idx` (`5.570`), `regic2018_saude_{centralidade,complexidade}_classe` (`5.570`, `1..6`) e `regic2018_hierarquia_{grupo,nivel}` (`4.632` municípios com célula `Hierarquia 3` explícita; arranjos populacionais retêm os índices urbanos completos).
- **Higiene (`dedupe-indicators`, `19s`) & Lakehouse (`--sync-lakehouse`, `6m37s`)**: **`0` duplicatas** e materialização completa em **`v17.parquet`**.

#### Estado Auditado Pós-Onda 7B-2 (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `572M` em disco, `PRAGMA integrity_check = ok`)**:
  - `territory_indicators`: **`3.067.735`** linhas (**`414`** `metric_key`s distintos, **`0` duplicatas**).
  - `territory_data_provenance`: **`263.991`** linhas (**`90`** `source_code`s distintos).
  - `mandates`: **`306.463`** linhas; `mandate_territory_votes`: **`298.844`** linhas; `public_facilities`: **`658.036`** linhas.
- **Lakehouse 5 Camadas (`data/lakehouse/`, `1,8G` em disco)**:
  - **Bronze CAS (`bronze/`)**: **`370`** objetos totais (**`98`** escritos na sincronização).
  - **Prata & Ouro (`warehouse/capiba/`)**: **`55.620`** `silver_rows_written`, **`3.067.735`** linhas em `silver_territory_indicators/latest.parquet`, **`23.560`** snapshots Ouro (`spot_checks_count = 2`, `splitting_clusters_count = 0`).
  - **Geoespacial (`geo/` + `tiles/`)**: **`42.503`** features (`3.070.488 B`).
  - **Vetorial + BM25 (`vector/` + `vector_parquet/`)**: **`318.144`** `vector_chunks_upserted`, **`326.883`** registros indexados em **`v17.parquet`** (`dataset_version = 17`: `vec_public_documents = 272.296`, `vec_legal_loa_corpus = 54.540`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`359.464`** nós; **`manifest_sha256_hex`**: **`3552b984435b72f11fec7f40c78b33b6dd925f0c86636eb1aea58db81b020aa5`**.

---

### 10.15 Onda 7B-3 ETL — FNDE `PNAE`, SENAPPEN `SISDEPEN`, INSS `AEAT` & DATASUS `SIH/SUS` Origem × Destino (`aec2f8c` & `12898f4`)

Verificação escopada (`cargo clippy -p capiba-etl --all-targets --no-deps -- -D warnings -A deprecated` com `0` avisos; `--lib -- --skip corpus_bundle::tests::export_corpus_bundle_excludes_runtime_signals_and_pii_tables --test-threads=1`: `215 passed / 0 failed`; `--bin capiba-etl -- apply_corpus_bundle_custody`: `3 passed / 0 failed`; builds `release`) e ingestão estritamente serial em cgroup v2 (`DEC-007`) executada em `2026-12-07` sobre `data/capiba_brasil.db` (**todas as etapas com `rc = 0`**). Adicionado leitor puro-Rust `#![forbid(unsafe_code)]` de arquivos DATASUS `.dbc` (PKWARE DCL *blast* + DBF v3 em [`crates/capiba-etl/src/common/dbc.rs`](../crates/capiba-etl/src/common/dbc.rs)) e leitor multi-aba ordenado em [`crates/capiba-etl/src/common/xlsx.rs`](../crates/capiba-etl/src/common/xlsx.rs), mantendo todos os novos arquivos, símbolos e docs em inglês e todas as métricas estritamente fora de `s_vital_ppm`, `s_epi_ppm` e `s_gov_ppm`.

#### Conectores Entregues & Recibos de Ingestão Serial (`rc = 0`)
- **FNDE / MEC — PNAE Repasses e Agricultura Familiar (`--sync-fnde-pnae`, `fnde_pnae.rs`, `fnde_pnae_agricultura_familiar`)**: ingestão direta das planilhas oficiais `SiGPC` (`2020`, `2021` e `2022` `is_provisional = 1`, `payload_sha256 = 718ddbd9...`), filtrando estritamente `ESFERA == "MUNICIPAL"` (`83` linhas estaduais excluídas no triênio), preservando `ApplicableUnknown` (`source_unavailable` sem zero-fill) quando repasse é `0` ou `%` ausente e tratando literal `"100% ou mais"`, gravando **`65.308` indicadores** em `4` chaves (`pnae_valor_transferido_brl`, `pnae_valor_agricultura_familiar_brl`, `pnae_agricultura_familiar_pct` e `pnae_atingiu_meta_30pct`) cobrindo `5.483` (`2020`), `5.518` (`2021`) e `5.371` (`2022`) municípios (`5.543` municípios distintos na série).
- **SENAPPEN / MJSP — `SISDEPEN` (`--sync-senappen-sisdepen`, `senappen_sisdepen.rs`, `senappen_sisdepen_custodia`)**: ingestão dos ciclos `17º` (`2024-S2`, `1.563` linhas, `887` municípios-sede / `4.684` `inapplicable`) e `19º` (`2025-S2`, `1.532` linhas, `870` municípios-sede / `4.701` `inapplicable`, `payload_sha256 = 57726a21...`), **separando estritamente celas físicas (`Cela física`) de prisão domiciliar/monitoramento eletrônico (`Domiciliar`)** e explicitando em proveniência que `ibge7` representa o município-sede do estabelecimento (não a origem dos custodiados), gravando **`15.780` indicadores** em `9` chaves (`sisdepen_{unidades_cela_fisica,vagas_capacidade,vagas_desativadas,populacao_cela_fisica,presos_provisorios_cela_fisica,populacao_domiciliar,taxa_ocupacao_fisica_pct,presos_provisorios_pct,deficit_vagas_fisicas}_sede`).
- **INSS / Previdência Social — `AEAT 2024` (`--sync-inss-aeat`, `inss_aeat_work_accidents.rs`, `inss_aeat_acidentes_trabalho`)**: extração em ordem de todas as `80` abas de `24Act58_01.xlsx` dentro de `aeat_2024.zip` (`payload_sha256 = cd121d8f...`, `2023` e `2024`), resolvendo sufixos `-UF`, códigos DATAPREV `{uf2}{ibge6}`, truncamentos de `24+` chars e aliases históricos (apenas `1` linha sem match: `"MA:Governador Edison Lobão"`), preservando `"-"` como `MeasuredZero` (`0`) e mantendo **CATs registradas (`total`, `tipico`, `trajeto`, `doenca_trabalho`) estritamente separadas de novas concessões anuais sem CAT/NTEP (`aeat_sem_cat_concessoes_novas`)** sob caveat explícito de mercado RGPS formal por município do estabelecimento empregador, gravando **`63.912` indicadores** em `6` chaves para **`5.326` municípios** (`10.652` pares município × ano).
- **DATASUS `SIH/SUS` Matriz Origem × Destino (`--sync-datasus-sih-od --years 2025`, `datasus_sih_od.rs`, `datasus_sih_od_regic`)**: download e decodificação em fluxo contínuo (`1` arquivo por vez) dos **`324/324`** arquivos `RD{UF}25{MM}.dbc` do FTP oficial DATASUS (**`0` falhas**, `payload_sha256 = 2d8e8829...`, `as_of_competencia = "2025-12"`, `is_provisional = false` frente às competências até `2609` no FTP), filtrando estritamente AIHs normais (`IDENT == "1"` -> **`14.513.314`** de `14.648.527` lidas, descartando `135.213` continuações `IDENT == "5"`), classificando `ICSAP` (Portaria SAS/MS `221/2008`, guarda `n >= 10`) e **pareando com `IBGE REGIC 2018`** (`sih_polo_regic_saude_pactuado`) para distinguir evasão evitável de atendimento pactuado de média/alta complexidade em polos regionais, gravando **`75.528` indicadores** em `14` chaves cobrindo **`5.570` municípios `ingested` (`+ 1` `source_unavailable`)**.
- **Higiene (`dedupe-indicators --db ...`) & Lakehouse (`--sync-lakehouse`)**: **`0` duplicatas** detectadas/removidas e materialização completa em **`v18.parquet`** / **`v19.parquet`** (`dataset_version = 19`).

#### Fontes Remanescentes da Parte VII Bloqueadas Externamente nesta Rodada
- **MDS / SAGI — `Censo SUAS: Unidades de Acolhimento Institucional` (`§1.7B.1 [P1]`)**: páginas SAGI/MDS retornaram HTTP `404` / redirecionamento para HTML (`/avisos`) ou `502` em `cadsuas`, sem CSV/XLSX direto aberto sem autenticação.
- **MDS / SAGI — `BPC Idoso vs PCD` (`§5.7B.1 [P1]`)**: `visdata.mds.gov.br:443` com erro `502` (*connection reset by peer*), `aplicacoes.mds.gov.br/sagi/servicos/misocial` redirecionando para HTML e Portal da Transparência omitindo separação Idoso × PCD (apenas SIAFI + PII).
- **BACEN — `SICOR v2` / `PROAGRO v1` (`§2.7B.3 [P3]`)**: `PROAGRO/v1` exige autenticação (`HTTP 401`) e consultas paginadas/agregadas em `SICOR/v2` retornaram `HTTP 500` (`Erro desconhecido`) e `HTTP 403` em `/$count`.

#### Estado Auditado Pós-Onda 7B-3 (`data/capiba_brasil.db` & `data/lakehouse/`)
- **SQLite (`data/capiba_brasil.db`, `600M` em disco, `PRAGMA integrity_check = ok`)**:
  - `territory_indicators`: **`3.288.263`** linhas (**`447`** `metric_key`s distintos, **`+33`** chaves na Onda 7B-3, **`0` duplicatas**).
  - `territory_data_provenance`: **`286.030`** linhas (**`94`** `source_code`s distintos).
  - `mandates`: **`306.463`** linhas; `mandate_territory_votes`: **`298.844`** linhas; `public_facilities`: **`658.036`** linhas.
- **Lakehouse 5 Camadas (`data/lakehouse/`, `2,1G` em disco)**:
  - **Bronze CAS (`bronze/`)**: **`382`** objetos totais (`102` gravados na última sincronização).
  - **Prata & Ouro (`warehouse/capiba/`)**: **`3.288.263`** linhas em `silver_territory_indicators/latest.parquet` (paridade exata `diff = 0` com SQLite), **`23.560`** snapshots Ouro (`spot_checks_count = 2`, `splitting_clusters_count = 0`).
  - **Geoespacial (`geo/` + `tiles/`)**: **`42.503`** features (`3.070.488 B`).
  - **Vetorial + BM25 (`vector/` + `vector_parquet/`)**: **`335.281`** `vector_chunks_upserted`, **`344.020`** registros indexados em **`v18.parquet`/`v19.parquet`** (`dataset_version = 19`: `vec_public_documents = 289.433`, `vec_legal_loa_corpus = 54.540`, `vec_pncp_contracts = 47`).
  - **Grafo CSR & Manifesto (`graph.rs`)**: **`359.464`** nós; **`manifest_sha256_hex`**: **`2d0e174489c762febca8649e12cf210c1ae74ee85c2afacbf76f0633c0c01cda`**.


