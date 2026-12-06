# Handoff para o 2º Swarm de ETL — Parte III / Bloco A (Julgamento, Máquina, Três Planos & Probabilidade: Caps. 27–32)

> **Escopo:** Achados tri-família verificados em conectores e oportunidades de enriquecimento de dados da **Parte III — Bloco A** (`DEC-055`, `DEC-056`, `DEC-058`, `#160`, `#163`).  
> **Nota de fronteira:** A auditoria principal não edita `crates/capiba-etl/src/connectors/` — os bugs de conectores abaixo ficam integralmente sob responsabilidade do 2º Swarm de ETL. O ajuste consumidor no Lakehouse (`lakehouse_sync.rs` para `pgfn_sanctions`/`tcu_sanctions` + paridade `DEC-014`) já foi entregue e verificado na **Wave 3A** (`2d52b02`).

---

## 1. Bugs Verificados em Conectores Atuais (`P1/ETL-BUG` e `P2/ETL-BUG`)

### 1.1 `[P1/ETL-BUG]` PGFN SIDA: dupla contagem de corresponsáveis, ausência de filtro `is_principal` e período sintético `"-Q3"`
- **Onde:** [compras_pgfn_tcu.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/compras_pgfn_tcu.rs#L722-L743) (também `:794`, `:809-818`, `:954-955`).
- **Problema:**
  1. `accumulate_pgfn_contractor_hit` (`:722-743`) deduplica `sample_inscricoes` (`:739`), porém acumula `hit.valor_cents += row.valor_cents` e `hit.inscricoes_count += 1` para toda linha de corresponsável repetida da **mesma** `numero_inscricao`.
  2. Embora `row.is_principal` seja extraído em `:794`, nem `by_contractor_cnpj` (`:809`) nem o match por `root8` (`:813`) separam dívida própria (`is_principal`) de co-responsabilidade solidária nem distinguem matriz (`cnpj14`) de grupo econômico (`root8`).
  3. As linhas `:954-955` gravam período sintético com `Utc::now().year()` + `"-Q3"` fixo em vez do exercício/trimestre real extraído do cabeçalho ou nome do ZIP da PGFN.
- **Ação esperada:** Deduplicar inscrições por `(cnpj, numero_inscricao)` antes de somar montantes/contagens, filtrar ou segregar explicitamente `is_principal = true` vs. co-responsabilidade solidária vs. `root8`, e extrair ano/trimestre reais da safra PGFN.

### 1.2 `[P1/ETL-BUG]` Bronze Parquet & Vector Lakehouse cegos para PGFN/TCU — `RESOLVIDO na Wave 3A (2d52b02)`
- **Onde:** [lakehouse_sync.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/lakehouse_sync.rs#L1580-L1609) (e `:2204-2265`).
- **Status:** **`RESOLVIDO na Wave 3A (commit local 2d52b02)`**. Tanto o passo Bronze Parquet quanto o passo Vector Lakehouse agora filtram `cgu_sanctioned`, `pgfn_sanctions`, `pgfn_divida_ativa`, `tcu_sanctions` e `tcu_certidoes`, reutilizando `has_active_sanction_as_of` e `extract_multi_issuer_sanctions_as_of` (`graph.rs:557-731`) com corte temporal `today_ymd`. Fica pendente apenas o conserto dos produtores PGFN/TCU acima (`1.1`) para alimentar metadado limpo.

### 1.3 `[P1/ETL-BUG]` TCE-RS LicitaCon: perda silenciosa de fundos, autarquias (DMAE/SAMAE) e RPPS com `is_truncated = false`
- **Onde:** [tce_captura.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/tce_captura.rs#L664-L708) (e `:770-797`, `:909`).
- **Problema:** `extract_rs_municipality_key_from_orgao` reconhece apenas `prefeitura`/`camara`/`municipio`/`pm`/`cm`, descartando contratos de Fundos Municipais de Saúde/Assistência, autarquias de água/saneamento (`DMAE`, `SAMAE`) e `RPPS` enquanto registra `is_truncated = false` em `territory_data_provenance` (`:909`).
- **Ação esperada:** Inspecionar colunas de código/município do cabeçalho LicitaCon (`cd_municipio_ibge` / `nm_municipio` se disponíveis em `:765`), ampliar o mapeador para fundos municipais/autarquias/RPPS e expor taxa/contagem de linhas não-mapeadas na proveniência (marcando truncamento/lacuna parcial quando significativo).

### 1.4 `[P1/ETL-BUG]` `inep.rs`: `inep_matriculas_basica` ausente de `territory_indicators`
- **Onde:** [inep.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/inep.rs#L306) (e `:375`, `:436`).
- **Problema:** O Censo Escolar persiste matrículas dentro de `public_facilities.metadata_json`, mas não grava a soma agregada municipal `"inep_matriculas_basica"` em `territory_indicators`. Na API/Store (`official_index.rs:18-51`), a Wave 3A (`2d52b02`) já religou as chaves consumidoras (`registro_civil_nascidos_vivos`, `cnes_equipes_esf`, `capag_indicador_*`, `tesouro_*`), faltando o produtor INEP emitir o agregado municipal em `territory_indicators`.
- **Ação esperada:** Agregar matrículas das escolas ativas por `territory_id` + `reference_year` ao final de `inep.rs` e fazer upsert de `"inep_matriculas_basica"` (unidade `"matriculas"`, sem incluir escolas extintas/paralisadas da `DEC-032`) em `territory_indicators`.

### 1.5 `[P2/ETL-BUG]` TCE-CE paginação: `break` em página `> 0` grava amostra parcial com `truncated = false`
- **Onde:** [tce_captura.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/tce_captura.rs#L1212) (e `:1223-1241`, `:1274`).
- **Problema:** Quando a página `0` retorna HTTP 200 e uma página `page > 0` falha por timeout/erro de JSON, o `break` sai mantendo `any_http_ok = true` e `truncated = false`, marcando uma fração parcial como `ingested` completo.
- **Ação esperada:** Definir `truncated = true` explicitamente antes do `break` em erros de paginação com `page > 0` (ou HTTP não-200).

### 1.6 `[P2/ETL-BUG]` `capag.rs` e `anatel.rs`: colapso de `None` vs `n.d.` e corte temporal `y > 2025`
- **Onde:** [capag.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/capag.rs#L775) (`:849`, `:906`) e [anatel.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/anatel.rs#L636-L680).
- **Problema:** Em `capag.rs`, indicadores individuais ausentes (`None`) devem preservar distinção de lacuna parcial sem fixar `reference_year = 2024` quando a planilha trouxer ano superior; em `anatel.rs`, o corte `y > 2025` descarta silenciosamente linhas válidas de `2026+` — substituir por janela dinâmica (`1990..=current_year + 1`) pegando o máximo ano validado do CSV.

---

## 2. Oportunidades de Expansão de Dados Públicos (Parte III — Bloco A: `T1`/`T3`/`T4`)

1. **SINASC Nascidos Vivos em `outcomes.rs` (`pesquisas/39` / TabNet DATASUS):**
   - Parear `taxa_mortalidade_infantil` (SIM/SINASC) com o denominador oficial exato de nascidos vivos SINASC (`"sinasc_nascidos_vivos"`) do mesmo exercício para blindar `small_live_births_lt_100` (`DEC-056`) sem depender apenas do fallback cartorial (`registro_civil_nascidos_vivos`, que pode sofrer sub-registro).
2. **Bitemporalidade explícita de vintages em SICONFI & IBGE (`Cap. 29 §2`):**
   - Preservar `reference_period` + `ingested_at` / hash de safra (`vintage`) nas retificações de RREO/DCA e revisões populacionais IBGE para auditar reaberturas e correções retrospectivas pós-fechamento contábil (`T3`/`T7`).
3. **Quantis de cauda pesada de contratos e pagamentos no Gold Lakehouse (`Cap. 31 §3–§5`):**
   - Além de `C1`/`C3` em `capital.js`, pré-computar no pipeline ETL/Gold mediana, `P90`, `P99` e razão `max / sum` de contratos e aditivos por município, identificando caudas do tipo Pareto/Pickands (`\alpha \le 2`) que invalidam médias simples em `T4`.

---

# Handoff para o 2º Swarm de ETL — Parte III / Bloco B (Medição, Amostra/Arquivo, Inferência, Decisão & Ajuste: Caps. 33–37)

> **Escopo:** Achados tri-família inéditos verificados em `crates/capiba-etl/src/connectors/` e oportunidades de expansão de dados para o 2º Swarm de ETL (`DEC-059`–`DEC-062`, `#171`, `#173`, `parte3_blocoB_tri_family.md`).  
> **Atualização de rastreio:** O 2º Swarm de ETL já entregou os itens da Seção 1 acima no commit `b697893` (*PGFN dedup/role/vintage, TCE-RS autarquias/TCE-CE trunc, INEP matriculas_basica, CAPAG/ANATEL cutoffs, SINASC/SIM & tail quantiles*). Já o lado consumidor de PGFN anti-Gatecrasher (`graph.rs`) e lookahead Brier S3\* (`lakehouse_sync.rs`) aterrisou na **Wave 3B** (`7fc2f83`).

---

## 3. Bugs Inéditos Verificados em Conectores Atuais (`Bloco B`)

### 3.1 `[P1/ETL-BUG]` CGU Fala.BR (`eixo_f_ouvidorias.rs`): `"arquivad"` contado como resolvido, censura à direita e omissão de não-aderentes
- **Onde:** [eixo_f_ouvidorias.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/eixo_f_ouvidorias.rs#L135-L138) (e `:261-271`, `:317-325`, `:344-359`).
- **Problema (Caps. 33–35):**
  1. `is_falabr_resolved_status` (`:137`) aceita qualquer substring `s.contains("arquivad")` como `resolved = true`, inflamando `falabr_taxa_resolucao_pct` com manifestações arquivadas **sem resposta de mérito** (distinguir explicitamente `arquivada_com_resposta` vs `arquivada_sem_resposta`).
  2. `falabr_tempo_medio_resposta_dias` (`:266-271, :357`) faz `sum_resolution_days / count_resolution_days` apenas sobre registros encerrados, gerando viés severo de censura à direita (prefeituras que não respondem ficam rápidas nos poucos casos triviais encerrados) sem expor contagens/taxas de censura nem limites mínimos (`Manski`).
  3. `:317-325` omite municípios fora do CSV sem separar `Inapplicable` (ouvidoria própria não-aderente ao e-Ouv) de `MeasuredZero`.
- **Ação esperada:** Separar `arquivada` por presença de resposta substantiva, expor `falabr_manifestacoes_abertas` e `falabr_taxa_censura_pct` (ou intervalo `[min, max]`) ao lado da média dos encerrados, e cruzar catálogo CGU de adesão Fala.BR (`Codd Inapplicable`).

### 3.2 `[P1/ETL-BUG]` INPE BDQueimadas (`ipea_inpe.rs`): soma multi-satélite, ausência de `MeasuredZero` e viés de colisor em `risco_fogo`
- **Onde:** [ipea_inpe.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ipea_inpe.rs#L123-L182) (e `:298-344`).
- **Problema (Caps. 33–34):**
  1. `parse_inpe_queimadas_csv` (`:137-141`) ignora a coluna `satelite`, somando passagens repetidas de múltiplos satélites (`AQUA_M-T`, `TERRA`, `NOAA-20`, `SNPP`, `GOES`) em `focos_queimadas_mes` e `queimadas_frp_total_mw`. Para comparabilidade interanual/espacial comparável (INPE BDQueimadas), deve-se filtrar pelo satélite de referência **`AQUA_M-T`** (ou expor explicitamente inventário multi-satélite em métrica separada).
  2. `:299-344` omite municípios com `0` focos no período em vez de registrar `MeasuredZero`.
  3. `:166-172, :301-305` calcula `queimadas_risco_fogo_medio` condicionado apenas a pixels onde já houve foco (viés de seleção/colisor) e grava `0.0` medido quando todos os focos trazem sentinela `-999`.
- **Ação esperada:** Filtrar `satelite == "AQUA_M-T"` na série principal comparável (com documentação clara), emitir `MeasuredZero` para municípios cobertos sem focos, e tratar `-999` como ausência (`None`) em vez de `0.0`.

### 3.3 `[P1/ETL-BUG]` PNCP (`pncp.rs`): janela `360d` amputando 1º–6/jan, aditivos de supressão e caminho legado sem uso
- **Onde:** [pncp.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/pncp.rs#L402-L435) (e `:691-705`; legado `:73-241`).
- **Problema (Cap. 34):**
  1. Para anos históricos (`offset = 1, 2`), `build_valid_pncp_windows` aplica `end - 359 dias` sobre `31/dez` (`PNCP_DEFAULT_WINDOW_DAYS = 360`), deslocando `start` para `06/jan` (`07/jan` em 2024 bissexto) e descartando contratos de 1º a 5/6 de janeiro. Dividir anos fechados em 2 janelas (`01/jan..30/jun` e `01/jul..31/dez`) usando o particionador já existente em `pncp.rs:380-398`.
  2. `:691-705` usa `.max(init_brl)` e `(global - initial).max(0)`, censurando aditivos legítimos de supressão contratual (`valorGlobal < valorInicial`).
  3. O caminho legado `fetch_pncp_contracts` (`:73-241`) lê só `pagina=1&tamanhoPagina=20`; após `grep` confirmando zero callers em produção/testes (`PODA-4`), removê-lo ou unificá-lo ao fluxo paginado `fetch_city_pncp_contracts_with_pop`.

### 3.4 `[P1/ETL-BUG]` PGFN (`compras_pgfn_tcu.rs:980-1022`): exposição `root8` × Gatecrasher + `data_inscricao`
- **Onde:** [compras_pgfn_tcu.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/compras_pgfn_tcu.rs#L980-L1022).
- **Problema (Cap. 35 §5 — Gatecrasher Paradox + Cap. 37 Lookahead):** Mesmo com a dedup de `b697893`, quando `match_scope == "cnpj_root_8"`, `compras_pgfn_tcu.rs` grava a inscrição da matriz/outra filial diretamente em `pgfn_sanctions` / `pgfn_divida_ativa` da contratada regular sem `data_inscricao` ISO no payload de sanções. A Wave 3B (`7fc2f83`, `graph.rs`) já bloqueou `cnpj_root_8` no consumidor de grafo/Brier, porém o produtor ETL deve separar `cnpj_root_8` em chave estritamente informativa (`pgfn_group_root8_exposure`) e preservar `data_inscricao` ISO (quando disponível no CSV) para vigência histórica exata.

### 3.5 `[P2/ETL-BUG]` Símbolos SIDRA em `ibge_extras.rs` e `outcomes.rs`
- **Onde:** [ibge_extras.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ibge_extras.rs#L90-L107) (`:171`) e [outcomes.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/outcomes.rs#L160-L208).
- **Problema (Cap. 33 §4 — Codd):** Em `ibge_extras.rs`, `.parse::<f64>().ok()` descarta `"-"` (zero estrutural medido pelo IBGE, crítico nas tabelas `9578` quilombola, `9718` indígena e `9883` favelas) junto com `".."`/`"..."`/`"X"` (sigilo/indisponível), e `:171` registra `IBGE_AGUA_6803_URL` fixo para todas as 7 tabelas. Em `outcomes.rs`, payload com apenas `"..."`/`"X"` combinado com falha HTTP parcial pode virar `MeasuredZero` com `reference_year: Some(2023)` fixo.

### 3.6 `[P2/ETL-BUG]` `sipia.rs` (`measured_zero` × ECA art. 132) e `registro_civil.rs` (`is_prov` + denominador mínimo)
- **Onde:** [sipia.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/sipia.rs#L633-L650) e [registro_civil.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/registro_civil.rs#L295) (`:313-321`).
- **Problema:** Em `sipia.rs:641`, municípios ausentes do CSV do SIPIA recebem `measured_zero` ("0 Conselhos Tutelares", contradizendo o ECA art. 132 — é sub-registro cadastral / `ApplicableUnknown`, não zero medido). Em `registro_civil.rs`, substituir `is_prov = *yr >= 2024` estático por comparação dinâmica com a safra divulgada / ano correntes e documentar/aplicar peso evidencial $V(n_{\mathrm{eff}}, n_0)$ em municípios pequenos antes de emitir taxa pontual por `1.000` NV.

---

## 4. Oportunidades de Expansão de Dados Públicos (Bloco B — Caps. 33–37)

1. **Dupla lista empírica independente para destravar `safe_two_list_capture_recapture` (`DEC-034`, Cap. 34):**
   - Cruzar **PNCP × TCEs estaduais / Querido Diário** (extratos de contrato publicados em diário oficial vs. PNCP) e **SIPIA/MDHC × IBGE MUNIC** (Conselhos Tutelares, dado que MUNIC cobre o censo dos 5.570 municípios), com chaves normalizadas sem `NULL` e controle explícito de dependência entre listas.
2. **Catálogo oficial CGU de entes aderentes ao Fala.BR (`Cap. 33 §4`):**
   - Ingerir a lista oficial de órgãos municipais aderentes ao e-Ouv/Fala.BR para distinguir Codd *I-mark* (`Inapplicable` — ouvidoria própria) de `MeasuredZero` *(nota: CadSUAS ativo/inativo fica podado por ser cadastro administrativo de convênio, não indicador operacional)*.
3. **Série radiométrica comparável (`INPE satelite=AQUA_M-T`) + `data_inscricao` PGFN + metadados de revisão (`SICONFI`/`SIM`/`SINASC`):**
   - Habilitar séries históricas consistentes e controle *as-of* sem *lookahead* (`Caps. 33, 37`). *(Coeficientes de variação da PNAD Contínua ficam como item opcional secundário por terem granularidade UF/RM e menor retorno na escala municipal).*

---

## 5. Bugs Verificados em Conectores — Bloco C (`Caps. 38–41`, `DEC-066`)

> **Mitigação defensiva nos consumidores (`Wave 3C`, `cbc0876`):** O lado consumidor (`official_index.rs`, `postgres_adapter/territory.rs`, `lakehouse_sync.rs`, `iceberg.rs`) recebeu fallbacks de liquidação RREO, preferência por exercício LOA fechado e isolamento de `loa_authorized` A-mark (`paid <= 0 && liq <= 0`), porém os 5 defeitos produtores abaixo precisam ser corrigidos pelo 2º Swarm de ETL para restaurar integridade na fonte.

### 5.1 `[P1/ETL-BUG]` SICONFI (`siconfi.rs:1251-1322`): RREO Anexo 02 sem DCA grava `paid_cents = 0`
- **Onde:** [siconfi.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/siconfi.rs#L1251-L1322) (`persist_siconfi_rreo_rows_db`).
- **Problema (Caps. 38, 41):** Quando RREO Anexo 02 (que não traz coluna *Despesas Pagas* por função) chega sem DCA prévia para o exercício (ex.: `2025` encerrado ou bimestres `2026-B1..B5`), grava `budget_basis = 'loa_authorized'` com `paid_cents = 0` e apenas `liquidated_cents > 0`. Além de exigir `liquidated_cents` nos consumidores (`Wave 3C`), o conector deve complementar *Despesas Pagas* via **RREO Anexo 01** / **DCA-I-E** e distinguir explicitamente na base quando o exercício está em regime provisório (`B1..B5`) vs. encerrado (`B6`/DCA).

### 5.2 `[P1/ETL-BUG]` CGU Emendas (`cgu_emendas.rs:193-201, 228-236, 268, 323-360`): homônimos fora da esfera federal e mistura estoque/fluxo
- **Onde:** [cgu_emendas.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/cgu_emendas.rs#L193-L360).
- **Problema (Caps. 38–40):**
  1. Casa autores federais contra `mandates WHERE status = 'active'` **sem filtrar `scope_level = 'federal'`**, causando colisão de homônimos com prefeitos/vereadores.
  2. Acumula valores nominais de **2014–2026** numa soma única gravada com `reference_year = 2026`, misturando estoque plurianual nominal com fluxo anual.
  3. Atribui `ano == 2022` à legislatura fixa `2023-02-01..2027-01-31` (legislatura anterior era `2019–2023`).
- **Ação esperada:** Exigir `scope_level = 'federal'` no match de parlamentares, persistir fluxo por `fiscal_year` individual sem misturar acumulado de 12 anos em `2026`, e mapear a legislatura correta de cada `ano`.

### 5.3 `[P1/ETL-BUG]` RFB QSA (`qsa.rs:182-185, 323-331, 345-379`): sobrescrita de proveniência, descarte de `data_entrada_sociedade` e `reference_year = 2026`
- **Onde:** [qsa.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/qsa.rs#L182-L379).
- **Problema (Caps. 38–39):**
  1. Chama `record_outcome_provenance_db(..., "rfb_qsa", &outcome)` **dentro do loop de CNPJs**, fazendo o último CNPJ (ex.: MEI/ausente) sobrescrever a proveniência inteira do município e apagar um `ingested` válido anterior.
  2. Descarta `data_entrada_sociedade` antes do `INSERT` e grava `reference_year = 2026` fixo, inviabilizando análise temporal *as-of* (sócio que entra antes vs. depois da posse/licitação).
  3. Sobrescreve `contractors.source_name`, apagando a origem real (`PNCP`/`TCE`) do fornecedor.
- **Ação esperada:** Agregar `Outcome` agregado do município antes de gravar `territory_data_provenance` uma única vez, preservar `data_entrada_sociedade` + ano real, e não sobrescrever `contractors.source_name` existente.

### 5.4 `[P1/P2/ETL-BUG]` IBGE/S2iD e ISP-RJ (`ibge_munic_sinisa_s2id.rs:1055-1117, 1992-2060`)
- **Onde:** [ibge_munic_sinisa_s2id.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ibge_munic_sinisa_s2id.rs#L1055-L2060).
- **Problema:**
  1. **S2iD (`P1`, `:1055-1117`):** grava valores nominais de **1991–1994** (pré-Plano Real: Cruzeiro / Cruzeiro Real / URV) em `s2id_prejuizo_economico_brl` rotulados como `"BRL"`, misturando moedas incompatíveis em séries históricas, além de omitir `MeasuredZero` para municípios sem ocorrência no exercício fechado.
  2. **ISP-RJ (`P2`, `:1992-2060`):** `.unwrap_or(0.0)` converte células vazias/sigilo (`:1996`) em zero falso (violação Codd) e grava anos parciais (`months_seen < 12`) na mesma `metric_key` anual de anos completos.

### 5.5 `[P2/ETL-BUG]` TSE (`tse.rs:248-254`): `status = "active"` atribuído antes de `term_start`
- **Onde:** [tse.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/tse.rs#L248-L254).
- **Problema (Cap. 38):** `classify_mandate_cycle` marca `status = "active"` mesmo quando `reference_date_ymd < term_start` (ex.: `elected_transition_2027`), contaminando consultas e cruzamentos que filtram mandatos em exercício.

---

## 6. Oportunidades de Expansão de Dados Públicos (Bloco C — `DEC-066`)

1. **Deflator oficial IPCA (IBGE SIDRA tabela `1737` / BCB SGS série `433`):** série macroeconômica leve para deflacionar séries nominais (`SICONFI`, `CGU Emendas`, `S2iD` pós-jul/1994) a reais constantes antes de comparações interanuais.
2. **Transferegov.br — Emendas Pix (`Transferências Especiais` / Planos de Ação):** separar estruturalmente transferências com finalidade vinculada vs. Emendas Pix sem objeto detalhado prévio em `S_gov`.
3. **SICONFI `extrato_entregas` (atraso/inadimplência contábil) + `RREO-01` `despesa_paga` por exercício:** aproveitar o endpoint `/tt/extrato_entregas` já consultado em `siconfi.rs` como sinal objetivo de atraso contábil e fechar a lacuna de pagamento no RREO Anexo 02.
4. **Preservação de `data_entrada_sociedade` (RFB QSA) × `term_start` (`mandates`) × `TSE prestacao_contas`:** habilitar ordenação temporal real (sócio entrante pré/pós-posse e pré/pós-licitação) sem *lookahead* (`Caps. 38–39`).
