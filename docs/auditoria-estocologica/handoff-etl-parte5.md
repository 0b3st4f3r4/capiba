# Handoff para o 2º Swarm de ETL — Parte V (`DEC-106`+)

> **Escopo:** Bugs verificados em conectores e oportunidades prioritárias de coleta de dados da **Parte V (`51`–`85`)**.  
> **Nota de fronteira:** A auditoria principal não edita `crates/capiba-etl/src/connectors/` — este documento organiza as entregas do 2º Swarm de ETL em fases isoladas para evitar propagação de regressões.

---

## 1. Estrato I (`L01`–`L05`) — Estrutura Obrigatória: Fase 5A (Correções) × Fase 5B (Novas Fontes, `DEC-106`)

### Primitiva Obrigatória de Proveniência (`data_provenance`)

Toda métrica climática, hidrológica, de queimadas ou estrutural de barragens da Fase 5A/5B deve carregar estado epistêmico explícito antes de chegar ao `Silver`/`Gold`:
- `observed` — medição direta dentro de janela e raio válidos;
- `extrapolated_within_radius` — estimativa por estação vizinha dentro do raio máximo permitido (exige `nearest_station_km`);
- `missing_sensor_outage` — estação/satélite existente com falha operacional, cobertura de nuvens ou passagem ausente (*dark-archive*, $\rho_{R,Y} \ne 0$);
- `missing_station_coverage` — ausência física de estação ou cobertura cadastral no território/raio (`NULL` obrigatório, **nunca** `0` ou `dark-archive` falso);
- `stale_registry` — cadastro presente com defasagem temporal acima do limite da fonte.

---

### Fase 5A — Correções de Regressão em Conectores Existentes (Executar antes da Fase 5B)

#### 1.1 `[P1/ETL-BUG]` IBGE MUNIC & SINISA (`ibge_munic_sinisa_s2id.rs:716, 877, 1712, 1728`): `is_truncated = false` fixo e normalização em `parse_munic_sheets`
- **Onde:** [ibge_munic_sinisa_s2id.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ibge_munic_sinisa_s2id.rs#L715-L718), `:875-881`, `:1712`, `:1726-1732`.
- **Nota de verificação:** `read_xlsx_named_sheets_from_reader` (`:392-399`) já casa nomes de abas via `normalize_pt_ascii(n) == wanted_norm`, preservando `"Governança"`/`"Habitação"` quando lido via ZIP. Contudo:
  1. `persist_munic_points_db` (`:877`) e `persist_sinisa_points_db` (`:1728`) gravam `is_truncated: false` **incondicionalmente**, mesmo quando abas/arquivos esperados do XLSX/CSV estão ausentes (`sheets_read.len() < specs.len()`).
  2. `parse_munic_sheets` (`:716`) faz `sheets.get(sheet_name)` exato sensível a acentos, falhando silenciosamente em testes ou chamadas diretas sem passagem por `read_xlsx_named_sheets_from_reader`.
  3. `persist_sinisa_points_db` (`:1712`) usa `scale_metric_x10000` sem guarda de finitude/overflow `checked_`.
- **Ação esperada:** Calcular `is_truncated` dinamicamente com base na cobertura real de abas/arquivos esperados; normalizar chaves em `parse_munic_sheets`; usar conversão segura `checked_` para escalar valores numéricos.

#### 1.2 `[P1/P2/ETL-BUG]` INPE Queimadas / IPEA (`ipea_inpe.rs:161-195, 247, 370-417`): perda de covariáveis multi-satélite e confusão zero vs. *dark-archive*
- **Onde:** [ipea_inpe.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ipea_inpe.rs#L161-L195), `:247`, `:370-417`.
- **Problema (`L04` — *dark-archive* $\rho_{R,Y} \ne 0$):**
  1. `:169-171` aplica `continue` se `!is_aqua` após incrementar `multisat_focos_count`, e `:379-392` condiciona `queimadas_max_dias_sem_chuva`, `queimadas_risco_fogo_medio` e `queimadas_frp_total_mw` a `m.focos_count > 0` (apenas `AQUA_M-T`), jogando fora covariáveis de risco mesmo com focos multi-satélite ativos e podendo gravar `max_dias_sem_chuva = 0.0` quando todas as leituras `AQUA` tiverem sentinela inválida.
  2. `:375` grava `focos_queimadas_mes = 0` quando não há registros sem distinguir `0` medido sob céu limpo de *dark-archive* (nuvens/sensor offline ou falha de ingestão).
  3. `:247` (IPEA) e `:400, 417` usam `scale_metric_x10000` sem `checked_`.
- **Ação esperada:** Separar `has_valid_max_dias` antes de emitir `queimadas_max_dias_sem_chuva`; preservar covariáveis multi-satélite em faixa própria (mantendo `focos_queimadas_mes` comparável `AQUA_M-T`); atribuir `data_provenance` explícita em meses sem focos; aplicar `checked_` em escalas numéricas.

---

### Fase 5B — Novas Fontes Estruturais e Geofísicas (`L04` / `L05`) + Regra de Cache

#### 1.3 `[DADO]` ANM / ANA — SNISB + SIGBM (Barragens e Risco de Liquefação Estática, `L05`)
- **Fonte:** Cadastro Nacional de Segurança de Barragens (`SNISB`, ANA) e Sistema Integrado de Gestão de Segurança de Barragens de Mineração (`SIGBM`, ANM — API/CSV público sem chave).
- **Objeto estocológico (`55:78` — `Sottile, Cueto & Sfriso 2020`):** Mapear barragens por `ibge7` destacando **CRI Alto**, **DPA Alto**, método construtivo **a montante** e **DCE negativa ou ausente** como alerta vital estrutural não-compensatório em `S_vital`.
- **Trava obrigatória pré-ingestão:** Antes de materializar indicadores no `Gold`, rodar auditoria de completude cadastral medindo fração de `ibge7` casando sem ambiguidade e idade mediana da última vistoria/DCE; classificar municípios sem cadastro ou registro vencido via `data_provenance` (`missing_station_coverage` / `stale_registry`) para evitar falso negativo de risco.

#### 1.4 `[DADO]` INMET — Catálogo de Estações Automáticas + Alert-AS (`L04`)
- **Fonte:** Catálogo e séries de estações automáticas INMET (`apitempo.inmet.gov.br`) e avisos severos `Alert-AS` (`apiprevmet3.inmet.gov.br`, aberto sem chave), complementando `CEMADEN × ANA HIDROWEB` (`handoff-etl-parte4.md`).
- **Objeto estocológico (`54:35, 49-51`):** Expor cobertura/inatividade real de sensores por município ($\rho_{R,Y} \ne 0$) e capturar avisos severos bitemporais (`t_disp` emissão × vigência) para calor extremo, rajadas ($W^3$) e chuvas intensas.
- **Travas obrigatórias anti-falso-positivo e bitemporalidade:**
  1. Como o Brasil possui apenas ~500–600 estações automáticas distribuídas de forma desigual, gravar **obrigatoriamente** `nearest_station_km` e um raio máximo explícito; além do raio, gravar **`NULL`** com `data_provenance = missing_station_coverage` (jamais extrapolar estação a 300 km nem rotular ausência de estação como falha de sensor).
  2. Capturar `Alert-AS` em formato **append-only com `payload_sha256`**, preservando versões substituídas/canceladas retroativamente para bitemporalidade real (`t_disp` vs. `t_ev`).
  3. **Regra de rota (`city_wiki.rs`):** É **proibido** servir ou cachear alertas meteorológicos/geofísicos vivos dentro do cache estático de 14 dias (`WIKI_CACHE_TTL_SECS`) de `/api/territories/{territory_id}/wiki`.

---

## 2. Estrato II (`L06`–`L10`) — Correções de Escala/Codd (Fase 5A) & Incerteza/Amostragem (Fase 5B, `DEC-110`)

### Fase 5A — Correções de Regressão em Conectores Existentes

#### 2.1 `[P1/ETL-BUG | L07+L08]` CAPAG (`capag.rs:78-91, 831, 885-903`): falso positivo `"Ausente" -> 4.0`, achatamento `CAPAG+` e `"n.d." -> "measured_zero"`
- **Onde:** [capag.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/capag.rs#L78-L91), `:831`, `:885-903`.
- **Problemas:**
  1. `capag_grade_to_score` (`:78-91`) usa `starts_with('A'..'D')`: strings como `"Ausente"` retornam `4.0` (`"A"`), `"Cancelado"` retorna `2.0` (`"C"`), `"Desclassificado"` retorna `1.0` (`"D"`), e os graus pós-2024 **CAPAG+ (`A+`, `B+`)** colapsam em `A`/`B`.
  2. `:885-903` grava `cnt == 0` (ex.: `capag_grade = "n.d."`) como `"measured_zero"` em vez de `source_unavailable` / `entity_omission_verified`.
- **Ação esperada:** Casar estritamente tokens normalizados exatos (`"A+"`, `"A"`, `"B+"`, `"B"`, `"C"`, `"D"`), retornando `None` para qualquer outro texto e mantendo escala estritamente ordinal (nunca média cardinal). **Nota de coordenação com runtime:** se emitir códigos discretos `45_000` (`A+`) e `35_000` (`B+`) em `capag_nota_score`, sincronizar em *lockstep* com [`official_index.rs:727-735`](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/official_index.rs#L727-L735) (que hoje só reconhece `40_000/30_000/20_000/10_000` e retorna `None` para outros valores).

#### 2.2 `[P1/P2/ETL-BUG | L07]` IBGE Pesquisas (`outcomes.rs:85-91, 256-278`): HTTP 200 vazio certificado como `MeasuredZero`
- **Onde:** [outcomes.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/outcomes.rs#L78-L95) e [`:256-278`](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/outcomes.rs#L256-L278).
- **Problema:** Quando IDEB/SIM/PIB retornam HTTP 200 sem linhas ou com células vazias/hífen fora do subconjunto literal `"..."`/`"X"`, `:270` retorna `OfficialFetchOutcome::MeasuredZero`, inflando `official_provenance_coverage_ppm` (`official_index.rs:941-952`); além disso `:85-91` ignora `Value::Number` e não verifica `.is_finite()` em `.parse::<f64>()`.
- **Ação esperada:** Retornar `SourceUnavailable` (Codd `applicable_unknown` / `NOT_OBSERVED`) para resposta vazia sem confirmação explícita de zero, aceitar `Value::Number` e filtrar `!val.is_finite()`.

#### 2.3 `[P2/ETL-BUG | L06+L08]` Truncamento e ano fixo em conectores irmãos
- **`ibge_extras.rs:163, 281-301`:** `scale_metric_x10000` sem `checked_` e gravação de `"ingested"` com `is_truncated = false` quando `< 7` tabelas SIDRA respondem (`tables_succeeded < specs.len()`). Usar `is_truncated = tables_succeeded < specs.len()` dinâmico e `checked_`.
- **`cgu_sancoes.rs:318, 335, 355, 366, 386, 394, 405`:** `reference_year = 2026` fixo no CEAF e `scale_metric_x10000` sem `checked_`. Usar ano dinâmico da carga/consulta e conversão `checked_`.
- **`registro_civil.rs:368`:** Trocar `scale_metric_x10000` restante por `checked_scale_metric_x10000` (já adotado em `:466`).

---

### Fase 5B — Novas Fontes de Incerteza Tipo B & Amostragem (`L08` / `L09`)

#### 2.4 `[DADO | L08]` SICONFI / Tesouro Transparente — Ranking ICF (Qualidade da Informação Contábil e Fiscal)
- **Fonte:** Matriz de Qualidade Contábil e Fiscal / Ranking SICONFI (Notas `A`–`E`, Tesouro Transparente CKAN aberto sem chave).
- **Objeto estocológico (`L08`, incerteza Tipo B $u_B$):** Ancorar a qualidade contábil declarada da **fonte** nos balanços DCA/RREO/RGF de cada ente, explicando divergências ou lacunas (`n.d.`) do CAPAG.
- **Trava obrigatória:** Armazenar estritamente como **nota ordinal de qualidade de fonte** ($u_B$ não-amostral); jamais converter `A`–`E` em multiplicador cardinal de erro amostral nem misturar com variância Tipo A.

#### 2.5 `[DADO | L09]` IBGE — PNAD Contínua Trimestral (SIDRA v3 com CV oficial) + Pesquisa de Pós-Enumeração do Censo 2022
- **Fonte:** IBGE SIDRA v3 (`PNAD Contínua` com erro-padrão e CV publicado por estrato) + dados públicos da Pesquisa de Pós-Enumeração / cobertura do Censo Demográfico 2022.
- **Trava geográfica anti-falácia ecológica (obrigatória no schema):** Como a PNAD Contínua **não possui desagregação para os 5.570 municípios** (apenas Brasil, Grandes Regiões, UFs, Regiões Metropolitanas e Capitais), exigir campo explícito `geo_level` (`br | macroregion | uf | metropolitan_region | capital_municipality | municipality`) com **proibição estrita de join ou propagação de CV da PNAD-C para municípios do interior**. Para cobertura nos 5.570 municípios, apoiar-se em registros censitários/administrativos (Censo 2022 universo, Pós-Enumeração como alerta macro de subcobertura, CadÚnico e RAIS).

---

## 3. Estrato III (`L11`–`L15`) — CNES/S2iD (Fase 5A) & Vigilância/Bacias/Biomas (Fase 5B, `DEC-114`)

### Fase 5A — Correções de Regressão em Conectores Existentes

#### 3.1 `[P1/ETL-BUG | L14]` CNES (`cnes.rs:80-109, 202-212, 317, 699, 747-757, 1052-1059, 1532`): deslocamento metropolitano por `co_municipio_gestor`, exclusão de `s_vital_ppm` e truncamento silencioso
- **Onde:** [cnes.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/cnes.rs#L80-L109), `:317, 699`, `:747-757`, `:1052-1059`, `:1532` (afeta diretamente `s_vital_ppm` / `cnes_per_100k` em `official_index.rs:708`, `postgres_adapter/territory.rs:854` e `lakehouse_sync.rs:885`, que filtram estritamente `facility_type IN ('ubs', 'caps', 'hospital_or_upa')`).
- **Problemas:**
  1. **Deslocamento para a capital (`:1052-1059`):** O bulk prioriza `co_municipio_gestor` antes de `co_municipio`, atribuindo hospitais estaduais/regionais localizados no interior ao código IBGE da capital gestora. **Trava obrigatória:** priorizar `co_municipio` / `codufmun` quando presente, **mantendo `co_municipio_gestor` como fallback** (pois layouts reais como `tbEstabelecimento202610.csv` nos testes `:1951, 2081` omitem `CO_MUNICIPIO`), e registrar flag de divergência quando `lat/lon` divergir do município gestor sob `tp_gestao == 'E'`.
  2. **Truncamento silencioso na API online (`:202-212, 317, 699`):** `public_ids.truncate(250)` deixa unidades acima de 250 com `detail_val = None` (`unit_code = 0`) descartadas em `:211`, enquanto `:699` grava `is_truncated: false`. Gravar `is_truncated = public_candidates_len > 250` e `source_total_records` real.
  3. **Saúde Indígena & categorias vitais (`:80-109, 747-757`):** Alinhar API online (`:82`) ao bulk mapeando tipos `71`, `72` (Saúde Indígena) e `74` para `"ubs"`, mapear `61` (Centro de Parto Normal) e `62` (Hospital-Dia) para `"hospital_or_upa"` (em vez de `"other"` ignorado por `s_vital_ppm`), e trocar `scale_metric_x10000` em `:1532` por `checked_`.

#### 3.2 `[P2/ETL-BUG | L14+L15]` S2iD (`ibge_munic_sinisa_s2id.rs:1016-1063, 1285-1365`)
- **Onde:** [ibge_munic_sinisa_s2id.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ibge_munic_sinisa_s2id.rs#L1016-L1063) e `:1285-1365`.
- **Ação esperada:** Emitir contador `s2id_cobrade_nao_classificado_registros` ($R_{\mathrm{inc}}$ explícito em vez de `None` silencioso), registrar métrica diagnóstica de atraso `data_registro - data_evento`, e corrigir `:1345, 1360` para não gravar `latest_yr` antigo na proveniência quando o registro for de `closed_ref_year` posterior com zero medido.

---

### Fase 5B — Novas Fontes Bitemporais, de Bacia & Biomas (`L13`–`L15`) com Travas Obrigatórias

#### 3.3 `[DADO | L15]` ANA / SNIRH — Ottobacias Estáticas × Hidroweb Dinâmico (Propagação real de $\Theta_{\mathrm{basin}}$)
- **Separação estrutural obrigatória:**
  1. **Ottobacias estáticas (nível 4/5, GeoPackage/CKAN aberto sem chave):** construir tabela topológica `ibge7 -> (ottobacia_id, downstream_ibge7s)` sem dependência de estações em campo, permitindo propagação a jusante de eventos `SNISB/SIGBM`, `S2iD` e `INPE` em `theta_basin_ppm` inclusive através de divisas estaduais (fechando a armadilha tipo Brumadinho/Paraopeba).
  2. **Hidroweb / Fluviometria dinâmica:** ingerir somente com checagem prévia de termos de redistribuição/cache, `station_status` explícito (não inferir de estação desativada), e regra de raio máximo / `nearest_station_km` equivalente ao INMET (nunca gerar $\Theta_{\mathrm{basin}}$ sobre estação morta).

#### 3.4 `[DADO | L13+L15]` DATASUS / OpenDataSUS — SINAN (`DT_SIN_PRI` × `DT_NOTIFIC`)
- **Fonte:** Microdados agregáveis sem PII do OpenDataSUS (`SINAN` — arboviroses, intoxicação exógena, violência).
- **Travas bitemporais anti-regressão obrigatórias:** Exigir versão explícita do arquivo + janela provisória por atraso de digitação/revisão retroativa (`DT_SIN_PRI` sintoma × `DT_NOTIFIC` notificação × data do corte do arquivo, evitando reescrita silenciosa do passado) e acompanhar de nota de subnotificação correlacionada à capacidade municipal ($\rho_{R,Y} \ne 0$).

#### 3.5 `[DADO | L14+L15]` IBGE Biomas Municipais + INPE TerraBrasilis (`PRODES` × `DETER-B`)
- **Fonte:** Malha oficial de Biomas por `ibge7` (IBGE) + INPE TerraBrasilis (`PRODES` e `DETER-B`, aberto sem chave).
- **Travas obrigatórias:** Usar Biomas IBGE por `ibge7` para eliminar inferência aproximada por coordenada de capital em `city_wiki.rs`; manter **`PRODES`** (estoque consolidado anual, uso estrutural) **estritamente separado** de **`DETER-B`** (alerta operacional com nuvens/falsos positivos, `data_provenance` provisória com `alert_status`), jamais misturando os dois sob o mesmo indicador.

---

## 4. Estrato IV (`L16`–`L20`) — INEP Censo (Fase 5A) & Vigilância/Fluxo Escolar (Fase 5B, `DEC-118`)

### Fase 5A — Correções de Regressão em Conectores Existentes

#### 4.1 `[P1/P2/ETL-BUG | L14+L20]` INEP Censo Escolar (`inep.rs:170-176, 252-254, 353-382, 675-714, 766-895`)
- **Onde:** [inep.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/inep.rs#L353-L382), `:675-714`, `:766-895` (`import_inep_schools_csv_db`, acionado pela CLI de produção `--import-inep` em [`main.rs:1572-1583`](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/main.rs#L1572-L1583)).
- **Problemas `[P1]`:**
  1. `import_inep_schools_csv_db` (`:766-895`) empilha 4 regressões vs. streaming (`ingest_inep_csv_stream`): descarta escolas `paralisadas` (`2`) e `extintas` (`3`) em `:818` (violando `DEC-032`), grava `metadata_json = '{}'` fixo (`:861`), fixa `Some(2024)` (`:886`) ignorando `NU_ANO_CENSO`, e grava `rows_imported` (**total nacional!**) como `records_count` de **cada** município (`:887`). **Fix estrutural:** delegar `import_inep_schools_csv_db` para `ingest_inep_csv_stream`.
  2. No streaming (`:353, 676-694`), `count_by_mun` conta `paralisadas` + `extintas` junto das ativas, gravando `"ingested"` / `"N escolas públicas reais"` mesmo com `active_schools == 0`. Contabilizar e reportar `active_schools` separado de `inactive_schools`.
- **Problemas `[P2]`:** `:170-176` lê `NU_ANO_CENSO` apenas em `rows_read == 1`; `:376` soma `QT_MAT_BAS` ausente como `0` sem contar escolas sem matrícula informada; proveniência em `:679, 697` usa `upsert_data_provenance_db` sem `ProvenanceMeta`.

---

### Fase 5B — Novas Fontes Bitemporais de Surtos & Fluxo Escolar (`L17` / `L20`)

#### 4.2 `[DADO | L17]` InfoDengue / Fiocruz API (`https://info.dengue.mat.br/api/alertcity`, aberto sem chave, chave `ibge7`)
- **Objeto estocológico (`67:65-69` — Paradoxo de Zero-Casos & Nowcasting):** Série semanal por município com `casos` observados, `casos_est` e banda `[casos_est_min, casos_est_max]`, `Rt` e nível de alerta `1–4`.
- **Travas obrigatórias anti-circularidade:**
  1. Armazenar **`casos` (observado bruto)** estritamente separado de **`casos_est [min, max]` (*nowcasting* modelado)**.
  2. Marcar obrigatoriamente as **últimas 4 semanas epidemiológicas como `is_provisional = true`** (truncamento à direita SINAN).
  3. **Proibição expressa:** é proibido alimentar `s_vital_ppm`, `s_epi_ppm` ou calibração Brier com `casos_est` (evita circularidade epistêmica ao calibrar índice contra premissas estacionárias do modelo de atraso SINAN).

#### 4.3 `[DADO | L20]` INEP — Indicadores Educacionais Municipais (Taxas de Rendimento & Distorção Idade-Série `TDI`)
- **Fonte:** Planilhas públicas anuais do INEP por município (`ibge7`, sem chave em `download.inep.gov.br`): Aprovação, Reprovação, Abandono e `TDI`.
- **Travas obrigatórias (`70:59-61` anti-Campbell):**
  1. Exposição **estritamente fora de `s_epi_ppm`**, exclusivamente como selo diagnóstico lateral ao lado de `taxa_participacao_saeb` (`parte4 §14`).
  2. Registrar flag explícita de ruptura metodológica pré/pós-2020 (mudança do corte etário pela Resolução CNE/CEB 2/2018 alterando `TDI` sem alteração de fluxo real) e nota documental de que `Abandono` no Censo Escolar é **autodeclarado pela escola** (não equivale à evasão medida).

---

## §5 — Estrato V (`L21`–`L25`): Custódia, Tafonomia de Portais, `CARE`/`FPIC` & Subnotificação (`DEC-120`, `DEC-122`)

### Fase 5A — Correções de Regressão em Conectores Existentes

#### 5.1 `[P1/ETL-BUG | L23+L24]` TCE-PE Contratos (`tce_captura.rs:158-184, 312-369, 414-430`)
- **Onde:** [tce_captura.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/tce_captura.rs#L312-L369).
- **Manter intacto:** aceitação de `AnoContrato` vazio em `parse_tce_pe_contracts_by_mun` (`:166`), pois as queries de `:324` e `:349` já filtram `?AnoContrato={year}` na URL e o campo pode vir omitido/nulo na resposta da API.
- **Corrigir `[P1]` (falsos `"measured_zero"` que corrompem séries `L23`):**
  1. **Modo bulk (`:333-341`):** se `Municipios!json` falhar (`pe_names_by_ibge` vazio) ou houver divergência ortográfica (`"São Caitano"` vs. `"São Caetano"`), `by_mun.get(...)` cai em `unwrap_or_default()` e grava `0` contratos com `"measured_zero"` em `:414`. Exigir `pe_names_by_ibge.contains_key(ibge) && !truncated` (ou fallback para consulta individual por `Municipio` / status `"source_unavailable"` quando não houver garantia de correspondência).
  2. **Modo fallback (`:355-366, 414`):** `:355` descarta `_trunc` quando `by_mun` retorna vazio; além disso `:414` emite `"measured_zero"` mesmo quando `agg.truncated == true`. Propagar `agg.truncated |= trunc` e gravar `source_unavailable` (sem gravar métrica `0.0`) sempre que `agg.count == 0 && agg.truncated`.
- **Poda confirmada (`DEC-120`):** NÃO adicionar série numérica separada `querido_diario_inicio_acervo_ano` em `eixo_f_ouvidorias.rs:751-764` (`availability_date` já persiste em `ProvenanceMeta.reference_period` em `:863`).

---

### Fase 5B — Novas Fontes Inéditas de Arquivo, Reclassificação & `CARE`/`FPIC` (`L21`, `L24`)

> Já cobertos no codebase e **não duplicar**: mortalidade infantil SIM (`outcomes.rs:25`), Censo 2022 Tabelas `9578`/`9718` Quilombola/Indígena (`ibge_extras.rs:32-35`), CGU Fala.BR e-Ouv e Querido Diário `/cities` (`eixo_f_ouvidorias.rs`).

#### 5.2 `[DADO | L24]` DATASUS SIM — Óbitos por Causas Mal Definidas (Cap. XVIII CID-10 `R00–R99`)
- **Objeto estocológico (`74` — Reclassificação intra-schema & supressão):** proporção anual de óbitos classificados em `R00–R99` (*garbage codes*) por município como auditor lateral da qualidade de registro civil e provável subnotificação institucional.
- **Travas obrigatórias:**
  1. Agregar **estritamente por município de residência (`CODMUNRES`, `ibge7`), nunca por município de ocorrência (`CODMUNOCOR`)**, evitando distorção por transferências hospitalares entre polos e cidades-dormitório.
  2. Manter **estritamente fora de `s_vital_ppm`** (selo diagnóstico de qualidade informacional).

#### 5.3 `[DADO | L21+L24]` FUNAI (Terras Indígenas) + INCRA / Fundação Cultural Palmares (Comunidades Quilombolas)
- **Objeto estocológico (`71:71-79` — Governança `CARE`/`FPIC` sobre camadas geográficas):** presença oficial reconhecida em bases abertas agregada por `ibge7` (Zero-PII; sem expor polígono ou localização fina sem mediação comunitária).
- **Travas obrigatórias:**
  1. Persistir `as_of_date` da extração e rótulo tipado de governança `CARE`/`FPIC`.
  2. **Proibição expressa:** nunca inferir `"NotConsulted"` a partir de ausência de registro em dumps abertos com defasagem de atualização (apenas restrição explícita ou presença territorial sinalizada para aviso comunitário).

#### 5.4 `[DADO | L24]` CGU Fala.BR / e-SIC (Pedidos LAI) + Snapshots Seletivos `BronzeCas` do `Querido Diário` (`/gazettes`)
- **CGU Fala.BR e-SIC (LAI — distinto de e-Ouv já ingerido):** métricas agregadas de transparência passiva por município (`taxa_atendimento_lai`, `negativas_sigilo_pct`, `tempo_medio_resposta_dias`, Zero-PII) preservando guarda `Inapplicable` (órgão não aderente) vs. `MeasuredZero` idêntica à de `eixo_f_ouvidorias.rs:545-577`.
- **`Querido Diário /gazettes` -> `LocalFsBronzeCas` (`bronze.rs:78-159`):** arquivamento seletivo SHA-256 de extratos contratuais e atos normativos oficiais (com **teto estrito de bytes/itens por município e janela**, evitando explosão de disco) como custódia contra desativação ou remoção silenciosa de portais municipais (`MIMDES 2006`).

---

## §6 — Estrato VI (`L26`–`L30`): Contabilidade Forense, Passivos Ocultos & Vintages (`DEC-123`, `DEC-126`)

### Fase 5A — Correções em Conectores Fiscais e de Emendas

#### 6.1 `[P1/P2/ETL-BUG | L29]` SICONFI (`siconfi.rs:105-109, 755-793, 941-1004`)
- **Onde:** [siconfi.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/siconfi.rs#L755-L793), `:105-109` e `:941-1004`.
- **Correções:**
  1. **`[P1]` `parse_siconfi_dca_rows` (`:105-109`):** substituir `(valor_reais * 100.0).round() as i64` pelo helper exato `json_value_to_cents` **já existente em `siconfi.rs:842`**, evitando perda de precisão em centavos e campos numéricos stringificados no JSON.
  2. **`[P2 — Defesa em Profundidade]` `parse_siconfi_rgf_metrics` (`:755-793`):** as consultas HTTP em `:1166, 1214, 2364` já passam `&co_poder=E`, porém `parse_siconfi_rgf_metrics` não valida os campos caso receba fixture/payload misto. Rejeitar itens com `co_poder != "E"` ou `!is_executive_siconfi_institution(inst)` quando preenchidos (mantendo aceitação quando ausentes em fixtures sintéticas).
  3. **`[P1]` `parse_siconfi_extrato_entregas` (`:941-1004`):** atenção ao schema real do SICONFI — `tipo_relatorio` indica `"P"`/`"S"`, enquanto retificações aparecem em **`status_relatorio` (`"RE"` / `"Retificado"`)** ou em múltiplas entregas homologadas para o mesmo `(entregavel, periodicidade, periodo)`. Capturar contagem de retificações ($N_2 - N_2'$) e atraso frente ao prazo legal sobre a 1ª entrega homologada.

#### 6.2 `[P2/ETL-BUG | L29]` CGU Emendas (`cgu_emendas.rs:161, 415-427`)
- **Onde:** [cgu_emendas.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/cgu_emendas.rs#L415-L427) (`parse_brl_cents` em `:102` já valida `is_finite() && *v > 0.0`).
- **Correção:** o CSV já interpreta `tipo_emenda` (`:161`), mas aggrega tudo apenas em `emendas_cgu_*`. Segregar `emendas_cgu_transf_especial_*` ("Emendas Pix" / Transferências Especiais) como série própria, **com proibição expressa de somar com `amendments.rs`** (que já ingere Emendas Pix via TransfereGov 2023–2026) no `official_index.rs`.

---

### Fase 5B — Novas Fontes Inéditas de Passivos Ocultos & Contas de Governo (`L29`, `L30`)

> Já cobertos e **não duplicar**: `rgf_despesa_pessoal_rcl_pct`, `rgf_dcl_rcl_pct`, `siconfi_dca_*` (`siconfi.rs:732-915`), Emendas Pix TransfereGov (`amendments.rs:29-31`) e certidões PJ TCU (`compras_pgfn_tcu.rs:48`).

#### 6.3 `[DADO | L29]` SICONFI — `RREO Anexo 07` (Restos a Pagar) & `RGF Anexo 05` (Disponibilidade de Caixa × RP, LRF art. 42) — **Prioridade `[P1]`**
- **Objeto estocológico (`79:42-46`):** fecha a maior lacuna de obrigações fora do exercício corrente (passivos empenhados e não pagos / insuficiência de caixa em final de mandato) usando a própria API pública já integrada no `siconfi.rs`, sem chave de API.

#### 6.4 `[DADO | L29]` `siconfi_retificacoes_count` & `siconfi_atraso_entrega_dias` (sobre `extrato_entregas`) — **Prioridade `[P1]`**
- **Trava obrigatória:** manter **estritamente fora de `s_gov_ppm`** (evita Goodhart/Campbell sobre declarações contábeis), atuando como selo lateral de pontualidade e frequência de republicação ($N_2 - N_2'$).

#### 6.5 `[DADO | L29+L30]` TCU `CADIRREG` + Pareceres Prévios de Contas de Governo dos TCEs — **Prioridade `[P2]`**
- **Escopo estrito (Zero-PII):** apenas agregado municipal `(ibge7, exercicio, veredito)` (Contas Aprovadas / Com Ressalvas / Rejeitadas) como âncora externa independente de balanço, com status `connector_pending` explícito para UFs cujos TCEs não possuam API/CSV aberto estável.

---

## §7 — Estrato VII & Encerramento da Parte V (`L31`–`L35`): Custódia de Domínios, Bacias Hidrográficas & Fluxo Judicial (`DEC-127`, `DEC-129`)

### Fase 5A — Correção Crítica de Domínio Oficial & Idempotência

#### 7.1 `[P1/ETL-BUG | L31+L33]` Validação de Domínios Oficiais & Proveniência (`channels.rs:14-32, 90-108`)
- **Onde:** [channels.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/channels.rs#L14-L32) e [`:90-108`](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/channels.rs#L90-L108).
- **Correções obrigatórias:**
  1. `is_official_brazilian_domain` (`:14-32`) divide apenas por `'/'` e `':'`, permitindo que `"https://phishing.com?.gov.br"` e `"https://phishing.com#.gov.br"` retornem **`true`**. Substituir por `reqwest::Url::parse` (**já disponível no workspace; ZERO crate `publicsuffix`**), exigindo `url.username().is_empty() && url.password().is_none()` e `host_str()` terminando em um dos 6 sufixos oficiais com **`host.len() > suf.len()`** (rejeita sufixo nu e domínios como `gov.br.evil.com`), além de checagem estrita de e-mail sem `'/' | '?' | '#' | ':'`.
  2. `seed_verified_federal_channels_db` (`:90-108`) grava `Some(2026)` fixo e `"ingested"` mesmo com `updated == 0`. Derivar `ref_year` dinamicamente de `now[..4]` e não gravar `"ingested"` quando `updated == 0`.

---

### Fase 5B — Novas Fontes Inéditas de Perímetro Biofísico (`L35`) & Contencioso Cívico (`L31`, `L32`)

> Já cobertos ou entregues anteriormente e **não duplicar**: `SNISB/SIGBM`, `INMET`, `CEMADEN × ANA Hidroweb/SNIRH + Ottobacias`, `IBGE Biomas + TerraBrasilis PRODES/DETER-B`, `FUNAI/INCRA CARE/FPIC`, `DATASUS SIM R00–R99`, `RREO A07 / RGF A05` e `TCU/TCEs`.

#### 7.2 `[DADO | L35]` ANA `Qualiágua` (`IQA`) + `SINIR`/`SINISA` Resíduos Sólidos — **Prioridade `[P1]`**
- **Objeto estocológico (`85` — Perímetro externo $\Theta_{\mathrm{basin}}$ físico):** qualidade medida da água superficial (`IQA`) e destinação de resíduos sólidos urbanos (`lixão controlado/a céu aberto` × `aterro sanitário`), substituindo o proxy estadual de saneamento em `compute_external_theta` por telemetria física real.
- **Travas obrigatórias:** exigir `nearest_station_km` para estações `Qualiágua` e `data_provenance` explícito (em linha com `parte5 §1.3` / `§3.3`).

#### 7.3 `[DADO | L31]` CNJ `Justiça em Números` / `DataJud` Agregado + Audiências de Custódia — **Prioridade `[P2]`**
- **Objeto estocológico (`81:58-60` — Demora processual e $\mathrm{TTS} < \mathrm{TTR}_{\mathrm{jud}}$):** Taxa de Congestionamento e tempo médio de tramitação ($\mathrm{TTR}_{\mathrm{jud}}$) por comarca / tribunal.
- **Travas obrigatórias:** Zero-PII, carimbo explícito **`geo_level = comarca | tribunal_uf | br`** (bloqueando atribuição municipal automática a municípios fora da sede de comarca), supressão com **$k \ge 5$ processos/casos** em comarcas pequenas anti-reidentificação, e **fora de `s_gov_ppm`**.

#### 7.4 `[DADO | L32]` CNMP / MPF Contagem Agregada Municipal de `TACs` — **Prioridade `[P2]`**
- **Escopo estrito (Zero-PII por construção de schema):** ingerir **exclusivamente contadores inteiros `(ibge7, dominio, status_tac, count)`** em Saúde, Educação, Meio Ambiente e Patrimônio — **nunca texto livre nem nomes de empresas/pessoas**, nunca como prova individual em $V = 0$, e com `connector_pending` explícito para Ministérios Públicos Estaduais sem API aberta.
