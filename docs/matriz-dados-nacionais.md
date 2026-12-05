# Matriz Nacional de Dados Oficiais (Avaliação Municipal Completa — 6 Eixos)

Este documento define o contrato canônico de dados do **Capiba** para garantir uma avaliação completa, auditável e juridicamente defensável de qualquer um dos **5.571 municípios brasileiros**, sob a política de **Zero Dado Sintético em Produção**.

---

## 1. Princípios Invioláveis de Integridade de Dados

1. **Zero Dado Sintético em Produção**:
   - Nenhuma dimensão de reputação, orçamento, contratos, mandatos, equipamentos ou malha territorial pode ser pontuada com números estimados, CNPJs fictícios, bancadas genéricas ou grades retangulares sintéticas.
   - A fixture offline (`offline_fixture` / `run_offline_fixture`) existe exclusivamente para testes unitários/E2E determinísticos sem rede e não faz parte do pipeline de produção.
2. **Separação Formal entre Omissão do Ente e Conector Pendente (`territory_data_provenance`)**:
   - **`ingested`**: fonte oficial primária consultada e ingerida com sucesso (carimbo `payload_sha256`, `reference_year`, `records_count`, `source_url`).
   - **`entity_omission_verified`**: consulta oficial concluída (`HTTP 200` ou dump oficial carregado), mas o ente público **não publicou/omitiu** os dados obrigatórios (ex.: inadimplência no SICONFI, ausência de contratos no PNCP sob a Lei 14.133/2021, ausência de CNES). Gera **alerta explícito de opacidade** no dossiê e na observabilidade 4D anti-sombra.
   - **`connector_pending`**: fonte ainda não conectada/ingerida pelo pipeline ETL do Capiba. Exibido como **"Não Auditado"** — **nunca penaliza** a nota do município.
   - **`source_unavailable`**: indisponibilidade temporária da API federal/estadual (timeout/5xx). Não penaliza o ente e agenda re-tentativa.
3. **Cascata Territorial 100% Oficial do IBGE**:
   - Nível preferencial: **RPAs / Subprefeituras oficiais** publicadas pelo município (ex.: Recife 6 RPAs) → **Bairros oficiais do IBGE Censo 2022** (~1.150 municípios que possuem malha oficial) → **Distritos oficiais + Setores Censitários (Urbano/Rural)** nos demais ~4.400 municípios.
   - **Proibição**: nunca gerar grades ou regiões sintéticas ("Região 1..6") em bancos de produção.
4. **Arquitetura Híbrida de Ingestão**:
   - **Batch Nacional / por UF**: dumps oficiais anuais ou eleitorais (TSE CSV/ZIP, INEP Censo Escolar, Censo SUAS/MDS, IBGE Malhas de Bairros/Setores Censitários, Mapa das OSCs/IPEA).
   - **Sob Demanda via APIs Vivas**: SICONFI (Tesouro Nacional), CNES (DataSUS), PNCP (Contratos/Licitações), IBGE Agregados Censo 2022 e Receita Federal QSA (filtrada estritamente aos CNPJs presentes em contratos, emendas e OSCs).

---

## 2. Os 6 Eixos Obrigatórios para Avaliação Completa

### Eixo A — Dinheiro Público Real (Orçamento, Contratos, QSA e Emendas)
| Fonte (`source_code`) | Origem Oficial | Granularidade / Tabela | Regra de Vínculo & Auditoria | Status |
| :--- | :--- | :--- | :--- | :--- |
| `siconfi_loa` | Tesouro Nacional — SICONFI (`DCA-Anexo I-E`) | Município × Função LOA (`budget_execution_loa`) | Empenhado, Liquidado e Pago reais em centavos (`i64`). 0 itens em `HTTP 200` → `entity_omission_verified`. | **Ativo (Live API)** |
| `pncp_contracts` | Portal Nacional de Contratações Públicas (`pncp.gov.br/api/consulta/v1/contratos`) | Município × Secretaria/Domínio LOA (`contractors`, `public_contracts`) | Consultas em janelas válidas ≤365 dias (`2024`, `2025`, `2026`), vínculo automático ao Município + Domínio LOA e disparo de QSA automático nos Top-N contratados. | **Ativo (Live API + `--sync-pncp`)** |
| `rfb_qsa` | Receita Federal — Dados Abertos CNPJ/QSA (BrasilAPI / Minha Receita) | Filtrado por CNPJ contratado/OSC (`contractor_partners_qsa`) + `/api/capital/qsa-alerts` | Alertas determinísticos ativos: sócios compartilhados entre contratadas e coincidência nominal com `mandates` sinalizada para verificação de homonímia. | **Ativo (Live API + CLI `--sync-qsa`)** |
| `parliamentary_amendments` | TransfereGov / MGI (`api.transferegov.gestao.gov.br` — Transferências Especiais) | Mandato × Município × Função (`parliamentary_amendments`) + `/api/capital/amendments` | Emendas parlamentares reais (2023–2025) em centavos inteiros cruzadas com mandatos federais reais. | **Ativo (Live API)** |

### Eixo B — Rede Física Real de Equipamentos Públicos e OSCs
| Fonte (`source_code`) | Origem Oficial | Tabela / Tipos | Status |
| :--- | :--- | :--- | :--- |
| `cnes_datasus` | Ministério da Saúde — CNES (`codigo_tipo_unidade=2,70,73,5` em paralelo) | `public_facilities` (`ubs`, `caps`, `hospital_or_upa` públicos SUS com CNES, endereço, bairro e lat/lon reais) | **Ativo (Live API filtrada)** |
| `inep_censo_escolar` | INEP / MEC — Microdados Censo Escolar | `public_facilities` (`school`, `daycare` públicos com código INEP) | **Ativo (`--sync-inep` + `--import-inep <csv>`)** |
| `censo_suas_mds` | MDS / SAGI — Censo SUAS (CadSUAS) | `public_facilities` (`cras`, `creas`, Centro Pop com ID SUAS e endereço oficial) | **Ativo (`--sync-suas`)** |
| `sipia_conselhos_tutelares` | MDHC — SIPIA / Cadastro Nacional de Conselhos Tutelares | `authority_units` (`tutelary_council`) + `public_facilities` (`ct_headquarters`) reais por município | **Ativo (`--sync-sipia`, com registro honesto de `source_unavailable` quando indisponível)** |
| `mapa_oscs_ipea` | IPEA — Mapa das Organizações da Sociedade Civil | `public_facilities` (`osc`) + pré-cadastro auditável para `community_orgs` | **Ativo (`--sync-oscs`)** |
| `mapas_culturais` | MinC / Rede Mapas Culturais | `public_facilities` (`cultural_space`, `sports_space`) | **Ativo (`--sync-mapas-culturais` + `--import-mapas-culturais <json>`)** |

### Eixo C — Socioeconômico e Resultados Reais
| Fonte (`source_code`) | Origem Oficial | Indicadores (`territory_indicators`) | Status |
| :--- | :--- | :--- | :--- |
| `ibge_censo2022_pop` | IBGE Agregados `4714` + `4712` | `populacao_total`, `domicilios_ocupados` (5.570 municípios em lote) | **Ativo (Live API)** |
| `ibge_censo2022_detalhado` | IBGE Agregados `9514` (idades exatas), `6805` (esgotamento adequado `11558[46290]`), `9543` (alfabetização 15+) | `populacao_0_17` real, `populacao_0_3` real, `saneamento_adequado_pct` real, `taxa_alfabetizacao_pct` real | **Ativo (Live API)** |
| `ibge_censo2022_renda_setores` | IBGE Agregados `10295` (Renda domiciliar per capita 2022) + `5938` (PIB municipal 2021) | `renda_domiciliar_per_capita_brl` e `pib_municipal_mil_brl` nos 5.570 municípios | **Ativo (Live API — 5.570 municípios)** |
| `inep_ideb_snis_sim` | IBGE Pesquisas 40/39/38 — INEP (**IDEB 2023** Anos Iniciais/Finais Rede Pública `78187`/`78192`), DataSUS/SIM (**Mortalidade Infantil 2022** `30279`) e IBGE (**PIB per capita 2021** `47001`) | `ideb_anos_iniciais`, `ideb_anos_finais`, `taxa_mortalidade_infantil`, `pib_per_capita_brl` com `SHA-256` por lote | **Ativo (Live API + `--sync-outcomes`)** |

### Eixo D — Representação Política Real (3 Esferas — TSE)
| Fonte (`source_code`) | Origem Oficial | Tabelas (`mandates`, `mandate_territory_votes`) | Status |
| :--- | :--- | :--- | :--- |
| `tse_eleicoes_2024_municipal` | TSE Dados Abertos (CSV/ZIP por UF — Eleições 2024) | Prefeito(a), Vice e Vereadores eleitos (`in_office`, 2025–2028) + votação real | **Ativo (`--sync-tse` + `--import-tse-cand <csv>`)** |
| `senado_federal_mandatos` | Senado Federal — API Oficial + Câmara dos Deputados (Leg. 57) | 81 Senadores reais + 648 Deputados Federais reais + canais oficiais validados | **Ativo (`--sync-senado` + `--sync-tse`)** |
| `tse_eleicoes_2022_est_fed` | TSE Dados Abertos — Eleições 2022 e 2026 (`2022` vigentes + `2026` transição `elected_transition_2027`) | Governador(a), Senadores, Deputados Estaduais e Federais no município | **Ativo (`--sync-tse` + `--import-tse-cand <csv>`)** |

### Eixo E — Geometria Territorial Intrabairro Real
| Fonte (`source_code`) | Origem Oficial | Cobertura | Status |
| :--- | :--- | :--- | :--- |
| `ibge_malhas_municipais` | IBGE Malhas v3 (`states/br-{uf}.geojson`) + Localidades (`distritos`, `subdistritos`) | 5.571 municípios + 10.751 distritos + 646 subdistritos oficiais | **Ativo (Live API)** |
| `ibge_malhas_bairros_setores` | IBGE Censo 2022 — `Agregados_por_bairros_basico_BR.zip` + Malha de Distritos/Setores (`GPKG`) | Bairros oficiais (~1.150 municípios) + Distritos e Setores Censitários Urbano/Rural (`census_tract`) | **Ativo (ZIP/GPKG oficial + `--sync-bairros` + `--sync-setores-rurais`)** |

### Eixo F — Canais Oficiais de Protocolo e Despacho
| Fonte (`source_code`) | Origem Oficial | Validação | Status |
| :--- | :--- | :--- | :--- |
| `falabr_cgu_ouvidorias` | CGU — Rede Nacional de Ouvidorias / Fala.BR (`https://falabr.cgu.gov.br/`) + Canais Federais Verificados (MPF, DPU, TCU, MDHC/Disque 100) | URLs oficiais semeadas no escopo nacional (`br`) + empacotamento PQC em `GET /api/signals/{id}/dispatch-pack` | **Ativo (Seed Federal + Dispatch Pack PQC)** |
| `canais_institucionais_verificados` | Curadoria auditada por OSC verificada (`POST /api/authorities/{id}/official-channels`) gravada no `audit_ledger` | Aceita exclusivamente domínios oficiais (`.gov.br`, `.leg.br`, `.mp.br`, `.jus.br`, `.def.br`, `.tc.br`) | **Ativo (Curadoria Auditada no Ledger)** |

---

## 3. Rastreabilidade de Cobertura na API

Cada município (e estado) expõe em **`GET /api/territories/{territory_id}/provenance`**:
- Lista completa das fontes oficiais verificadas por eixo (`axis_code`, `source_code`, `status`, `reference_year`, `records_count`, `source_url`, `payload_sha256`, `checked_at`, `detail`).
- Contadores consolidados: `ingested_sources`, `entity_omissions_verified`, `pending_connectors`, `unavailable_sources` e `axes_summary` (status agregado de cada um dos 6 eixos `A..F`).

---

## 4. Plano Faseado de Implementação

- **Fase 1 (Implementada agora)**:
  - Tabela `territory_data_provenance` no schema + migração automática + endpoint `GET /api/territories/{id}/provenance`.
  - Modo **Zero Dado Sintético** padrão no ETL nacional (`--brasil` / ativação nacional): remove grades sintéticas, equipamentos fictícios, mandatos genéricos, LOA estimada e contratos sintéticos; grava `connector_pending` / `entity_omission_verified` / `source_unavailable` com carimbo criptográfico no banco.
  - Conector **IBGE Censo 2022 completo** (população total, domicílios ocupados, **população 0–17 real**, **população 0–3 real**, **saneamento adequado % real** e **taxa de alfabetização % real**).
  - Conector **PNCP Contratos Reais** (`pncp.gov.br/api/consulta/v1/contratos`) com classificação automática de domínio LOA e distinção rigorosa entre `ingested`, `entity_omission_verified` e `source_unavailable`.
- **Fase 2 (Implementada)**:
  - Ingestão oficial de **17.482 bairros IBGE Censo 2022** em 895 municípios (`--sync-bairros`), **81 Senadores reais** (`--sync-senado`), **763 emendas parlamentares TransfereGov/MGI** (`GET /api/capital/amendments`), **CNES público filtrado em 4 tipos** (`codigo_tipo_unidade=2,70,73,5`), **Receita Federal QSA** (`--sync-qsa` + `GET /api/capital/qsa-alerts`) e importadores streaming CSV para **TSE 2024/2022** (`--import-tse-cand`) e **INEP Censo Escolar** (`--import-inep`).
- **Fase 3 (Implementada)**:
  - **Indicadores de Resultado Reais (`--sync-outcomes` / `--sync-outcomes-all`)**: IDEB 2023 Anos Iniciais e Finais (INEP), Mortalidade Infantil 2022 (DataSUS/SIM) e PIB per capita 2021 (IBGE) via API IBGE Pesquisas 40/39/38 com `SHA-256` e proveniência gravada.
  - **Eixo F — Despacho Real & Curadoria Auditada**: canais federais oficiais validados (`Fala.BR/CGU`, `MPF`, `DPU`, `TCU`, `Disque 100/MDHC`), `POST /api/authorities/{id}/official-channels` (exigindo OSC verificada + domínio `.gov.br`/`.leg.br`/`.mp.br`/`.jus.br`/`.def.br`/`.tc.br` + trilha no `audit_ledger`) e `GET /api/signals/{id}/dispatch-pack` (ofício fundamentado pronto para protocolo + canais oficiais + assinatura pós-quântica `ed25519+ml-dsa-65`).
  - **Transparência no PWA (`web/app.js`, `sw.js v4`)**: exibição direta no Dossiê Territorial dos indicadores de resultado (IDEB, Mortalidade Infantil, PIB per capita), do painel **Proveniência Oficial dos 6 Eixos** e das **Emendas Parlamentares Reais (TransfereGov/MGI)**.
- **Fase 4 (Implementada)**:
  - **PNCP + QSA Automático (`--sync-pncp`)**: correção definitiva do `HTTP 422` via janelas válidas de até 365 dias (`2024`, `2025`, `2026`) + disparo automático de QSA (Receita Federal) para os Top-N CNPJs contratados.
  - **TSE 3 Ciclos (`--sync-tse`) & Câmara Leg. 57**: suporte temporal explícito (`in_office`, `elected_transition_2027`, `ended`) cobrindo 2022, 2024 e 2026 com registro honesto de `source_unavailable` quando o CDN/WAF do TSE bloqueia downloads automatizados.
  - **Eixo B Completo (`--sync-suas`, `--sync-inep`, `--sync-oscs`, `--sync-sipia`)** + **Eixo C Nacional** (`5.570` municípios com `renda_domiciliar_per_capita_brl` IBGE 10295/2022 e `pib_municipal_mil_brl` IBGE 5938/2021).
- **Fase 5 (Implementada)**:
  - **Motor 4D de 2 Índices Inteiros (`capiba-core` WASM)**: `compute_official_outcome_index` lado a lado com a Nota de Responsividade Cívica (penalidade exclusivamente sobre `entity_omissions_verified`, zero penalidade para `connector_pending`/`source_unavailable`).
  - **Novos endpoints**: `GET /api/states/overview` (27 UFs) e `GET /api/municipalities/compare?ids=...`.
  - **PWA Offline-First (`web/`, `offline-queue.js`, `sw.js`)**: Ofício PQC & Fala.BR, Painel de Capital & QSA, Mapa Interativo do Brasil (27 UFs) + Comparador de Municípios, Curadoria Auditada de Canais `.gov.br` e Fila Offline IndexedDB (sem persistir GPS nem CPF).
- **Fase 6 (Implementada)**:
  - **Hardening HTTP & Rate-Limiting (`security.rs`)**: CSP estrita, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, HSTS condicional e rate-limit deslizante (`429` + `Retry-After`).
  - **Agendador Interno, Âncora Merkle PQC & Graceful Shutdown (`scheduler.rs`)**: `GET /api/ledger/anchors`, `GET /api/auth/govbr/config`, `CAPIBA_ETL_CRON_HOURS`, `CAPIBA_MERKLE_ANCHOR_HOURS` e `PRAGMA wal_checkpoint(TRUNCATE)` em `SIGINT`/`SIGTERM`.
  - **Deploy Kubernetes (Umbrella Helm & k3s) & VPS Nacional**: `Dockerfile` multi-stage não-root, `deploy/helm/capiba/`, `deploy/k3s/integration-test.sh`, `docker-compose.yml`, `deploy/{Caddyfile*,entrypoint.sh,litestream*.yml,vps-br/,tofu/magalu-cloud/}` e [docs/operacao-e-deploy.md](operacao-e-deploy.md).
- **Fase 7 (Implementada — Enciclopédia Viva, Mapas Culturais, Setores Rurais, WASM & Cofre Temporal)**:
  - **Eixo B & E ampliados**: conector `mapas_culturais` (MinC, `--sync-mapas-culturais`, `--import-mapas-culturais`), malhas de bairros/setores rurais (`--sync-bairros-geojson`, `--sync-setores-rurais`), `sync-tse-dump` verificado por SHA-256 e banco curado hero (`sync-hero-bank`).
  - **Enciclopédia Viva das 3 Superfícies (`GET /api/territories/{id}/wiki`)**: leitura separada em `S_vital`, `S_epi` e `S_gov` com ciclo solar NOAA/Meeus e clima.
  - **Zero-Trust & Proteção Anti-Retaliação**: `capiba-wasm` (`web/wasm/capiba_wasm.wasm`), **Cofre Temporal Pré-Retaliação** (`/api/vault/{seal,verify}`), **Passes Territoriais Cegos** (`/api/auth/pass-broker/*`), 2FA OTP por e-mail e `purge-synthetic` / `migrate-identity` / `re-enrich-offline`.
- **Fase 8 (Implementada — Lakehouse Estocológico, Federação Ativa & Anti-Goodhart `DEC-003`)**:
  - **Lakehouse Público Zero-PII (`capiba-lakehouse` + `capiba-etl --sync-lakehouse`)**: Bronze CAS, Prata/Ouro Arrow/Parquet zero-float, `PMTiles v3` (`GET /api/tiles/br.pmtiles` HTTP 206), grafo societário `CSR` (`/api/lakehouse/graph/...`) e busca híbrida acoplada ao `harness.rs` do Assistente IA.
  - **Federação Ativa (`capiba-federation` + `federation_client.rs`)**: DKG e cerimônias `FROST t-of-n` + `ML-DSA-65`, `HyParView` 2PC, custódia bitemporal `redb`, watchdog solar, `ForkLocalLineage` e mTLS.
  - **Diagnóstico Não-Comparativo Anti-Goodhart (`DEC-003`) & Decisão 2-A**: leitura diagnóstica sem placar competitivo na vitrine principal (`reputation_repo.rs`, `web/js/reputation.js`), mantendo comparação par-a-par restrita ao Comparador em `Brasil 27 UFs`.
