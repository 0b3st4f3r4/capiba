# Handoff para o 2º Swarm de ETL — Parte II / Bloco A (Matemática, Caps. 09–15)

> **Escopo:** Achados objetivos em conectores e oportunidades de enriquecimento identificadas na auditoria tri-família do Bloco A (`DEC-046`).  
> **Nota de fronteira:** A auditoria principal não editou `crates/capiba-etl/src/connectors/` nem `common/mod.rs` — os itens abaixo ficam sob responsabilidade do 2º Swarm de ETL.

---

## 1. Defeitos / Riscos Matemáticos nos Conectores Atuais

### 1.1 Guarda `is_finite()` + teto `FP64` ($2^{53}$) ao escalar BRL × `10_000`
- **Onde:** [common/mod.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/common/mod.rs#L14-L16) (`scale_metric_x10000`) e [capag.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/capag.rs#L338-L356).
- **Problema (Cap. 10):**
  1. `(val * 10_000.0).round() as i64` converte `NaN`/`inf` silenciosamente para `0` (ou satura `i64::MAX`/`MIN` sem erro), fabricando **zero medido** indistinguível de ausência real. Recomenda-se variante falível `checked_scale_metric_x10000(val: f64) -> Option<i64>` rejeitando `!val.is_finite()` (e opcionalmente `val < 0.0` onde aplicável).
  2. Em `capag.rs`, valores agregados estaduais ou metropolitanos em `capag_divida_consolidada_brl` e `capag_rcl_brl` (~`10^11`–`10^12` BRL) multiplicados por `10_000` chegam perto do limite exato de inteiros do `FP64` ($2^{53} \approx 9{,}007 \times 10^{15}$), além de riscos de `overflow` em somatórios. Recomenda-se guardar montantes monetários grandes em `cents` inteiros (`i64` ou decimal string -> centavos) sem passar por `f64 * 10_000.0`.
  3. Ademais, `capag_nota_score` (`"nota_1_4"`) é ordinal (`ScaleKind::Ordinal`, Caps. 09–10); garantir que nenhum consumidor BI/SQL o agregue por média aritmética.

### 1.2 Fluxo plurianual rotulado como ano único em `tce_captura.rs`
- **Onde:** [tce_captura.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/tce_captura.rs#L930-L964) (`mun_best`).
- **Problema (Cap. 13 — Acumulação vs. Fluxo):** `mun_best` soma `entry.1 += agg.count` e `entry.2 += agg.total_brl` atravessando **todos** os arquivos ZIP anuais, mas grava em `territory_data_provenance` `reference_year = Some(*max_yr)` e `source_total_records = Some(*tot_cnt as i64)` como se o acumulado plurianual pertencesse exclusivamente a `*max_yr`. Recomenda-se distinguir acumulação por exercício fiscal (ou registrar o intervalo real no metadado de proveniência) para não distorcer métricas anuais por habitante nem `is_truncated`.

---

## 2. Oportunidades de Dados para Elevar a Qualidade Analítica (Bloco A)

1. **Estoques fiscais reais vs. fluxos anuais (Cap. 13):**
   - Conectar **SICONFI RGF / DCA Anexo I-AB** (disponibilidade de caixa bruta/líquida, dívida consolidada líquida, restos a pagar processados e não processados) além do Anexo I-E.
   - Padronizar cobertura nacional de **`capag_indicador_3_liquidez`**, **`capag_indicador_2_poupanca`**, **`capag_divida_consolidada_brl`** e **`capag_rcl_brl`** (já presentes em [capag.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/capag.rs#L338-L344)) para substituir futuramente o resíduo anual da LOA em `reserve_i64` por estoque real de liquidez fiscal (`DEC-024`/`DEC-043`).

2. **Séries multianuais homogêneas, datas ISO & bitemporalidade real (Caps. 11 & 15):**
   - Ingerir safras históricas completas (ex.: SICONFI/RREO `2019–2025`, IDEB `2017/2019/2021/2023`, SIM `2018–2024`, SINISA, TCEs) para manter o operador $f_t$ homogêneo ao longo das trajetórias no Lakehouse.
   - Preservar **`source_published_at` / `ingested_at`** reais nos conectores de alta revisão (`siconfi.rs` `extrato_entregas`, `tce_captura.rs`, `compras_pgfn_tcu.rs`, `eixo_f_ouvidorias.rs`) para eliminar dependência de `computed_at` do snapshot atual em `recorded_at` (`DEC-044`).
   - Garantir **`start_date`/`end_date` ISO (`YYYY-MM-DD`)** nos contratos de `tce_captura.rs` e `compras_pgfn_tcu.rs` (e preservação em `SilverRow::ContractPncp`) para habilitar detecção de fracionamento (Lei 14.133) em **janela móvel de 12 meses** (virada dez→jan).

3. **Equivalência de entidades & denominadores reais para intervalos (Caps. 09 & 10):**
   - Extrair **raiz de 8 dígitos do CNPJ** (`matriz/filial` na RFB) e relacionar `contratada -> sócio -> empresas sancionadas/fênix` cruzando `compras_pgfn_tcu.rs` + `cgu_sancoes.rs` + `qsa.rs` como arestas tipadas para `CsrCivicGraph`.
   - Extrair extração de código `CNES`/`INEP` de objetos contratuais (`pncp.rs`, `tce_captura.rs`) para alimentar `contract_facilities` + `facility_geo.rs`.
   - Garantir presença sistemática de **`nascidos_vivos`** (`registro_civil.rs`) e **margens de erro/amostra oficiais IBGE** (PNAD/Censo) para substituir a meia-largura heurística `±5%` (`50_000 ppm`) em `official_index.rs` (`DEC-044`).

4. **Observabilidade digital ($\sigma$-álgebra de captação cívica, Cap. 15):**
   - Consolidar cobertura de conectividade móvel/banda larga por município/distrito em `anatel.rs` (`DEC-046`) para cruzar com densidade de relatos cívicos e explicitar territórios em **sombra digital** ($\mathbb{P}(\text{relato} \mid \text{evento}) \approx 0$ por falta de conectividade, evitando confusão com ausência de problema).

---

# Handoff para o 2º Swarm de ETL — Parte II / Bloco B (Filosofia & Epistemologia: Caps. 16–20)

> **Escopo:** Achados tri-família do Bloco B (`DEC-050`, `#143`, `#145`, `parte2_blocoB_tri_family.md`).  
> **Fronteira:** Itens dentro de `crates/capiba-etl/src/connectors/` permanecem exclusivamente sob responsabilidade do 2º Swarm de ETL.

## 3. Defeitos `P1` em Conectores Atuais (Bloco B)

### 3.1 Duplicação `compras_pgfn_tcu.rs` × `pncp.rs` e valor estimado de edital gravado como contrato ativo (`P1-B5`)
- **Onde:** [compras_pgfn_tcu.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/compras_pgfn_tcu.rs#L524-L560) vs. [pncp.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/pncp.rs#L1688-L1724).
- **Problema (Cap. 18 — Pluralismo sem Duplicação Espúria):**
  1. `:524` gera `ct_id = format!("cgov-ct-{}", slugify(&item.numero_controle_pncp))` separado do ID criado por `pncp.rs` sobre o **mesmo** `numero_controle_pncp`, criando linhas duplicadas em `public_contracts` e distorcendo `UnverifiedHighValueSilence`, `detect_contract_splitting` e fluxos do grafo CSR (`graph.rs`).
  2. `:525` grava `valor_estimado_brl` (estimativa de licitação) em `initial_value_cents` com `paid_value_cents = 0` e `status = 'active'` (`:539`), apesar de `valor_homologado_brl` já existir em `:530`.
- **Ação esperada:** Unificar/deduplicar pela chave canônica `numero_controle_pncp`, preferir `valor_homologado_brl` quando contratado, e separar explicitamente estágio pré-contratual (`estimated_tender`) de `active` (`signed_contract`).

### 3.2 Sanções CGU expiradas/cumpridas ou suspensas marcadas como `"cgu_sanctioned": true` ativo (`P1-B6`)
- **Onde:** [cgu_sancoes.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/cgu_sancoes.rs#L539-L569).
- **Problema (Cap. 19 — Assimetria de Risco):** `persist_cgu_sanctions_db` marca `"cgu_sanctioned": true` de forma cega mesmo quando todas as penalidades da contratada já expiraram (`end_date < today`) ou estão suspensas judicialmente. O lado consumidor em `graph.rs` e `lakehouse_sync.rs` já ganhou filtro de vigência na Onda 2B (`bc348e9`), mas o produtor ETL continua emitindo a flag booleana bruta.
- **Ação esperada:** Classificar no overlay por empresa `status = active | expired | suspended` usando `end_date`/`situacao`, só setando `"cgu_sanctioned": true` (ou `"has_active_sanction": true`) quando houver ao menos uma sanção vigente, preservando o histórico vencido separado.

## 4. Oportunidades de Dados para Elevar a Qualidade Analítica (Bloco B)

1. **Preservação explícita de contradições entre fontes oficiais (`LPA2v`, Cap. 18):**
   - Manter séries separadas e comparáveis entre **SICONFI × TCEs estaduais** ([tce_captura.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/tce_captura.rs)) e **PNCP × ComprasGov × Querido Diário** ([eixo_f_ouvidorias.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/eixo_f_ouvidorias.rs)), materializando divergências contábeis/contratuais no Silver/Gold sem sobrescrita silenciosa.
2. **Transparência ativa, agnotologia e voz institucional (Caps. 17 & 20):**
   - Enriquecer `eixo_f_ouvidorias.rs` com estatísticas **LAI / Fala.BR** (taxa de negativas, omissões de prazo, recursos providos em 1ª/2ª/CMRI) como sinal empírico de opacidade/contestabilidade.
   - Extrair da **IBGE MUNIC** ([ibge_munic_sinisa_s2id.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ibge_munic_sinisa_s2id.rs)) existência, paridade e caráter deliberativo dos **Conselhos Municipais** (Saúde, Educação, Assistência Social, Conselho Tutelar).
3. **Reabilitação documental & baixas objetivas (Cap. 19):**
   - Ingerir vigência/baixas no **CEIS/CNEP**, certidões **CND RFB/PGFN** e anulações/distratos em Diários Oficiais (`sync_querido_diario_db`) para evitar estigma perpétuo sobre PMEs regularizadas.

---

# Handoff para o 2º Swarm de ETL — Parte II / Bloco C (Física, Química & Biologia: Caps. 21–26)

> **Escopo:** Achados tri-família do Bloco C (`DEC-054`, `#149`, `#150`, `#153`, `parte2_blocoC_tri_family.md`).  
> **Fronteira:** Arquivos em `crates/capiba-etl/src/connectors/` permanecem exclusivamente sob responsabilidade do 2º Swarm de ETL.

## 5. Defeito `P1` em Conector Atual (Bloco C)

### 5.1 Mistura de leitos UTI privados na capacidade pública SUS (`P1/ETL-BUG`)
- **Onde:** [cnes.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/cnes.rs#L1035) (lines `:1035`, `:1170`, `:1220`).
- **Problema (Cap. 24 — Buffers & Capacidade Física Efetiva):** `entry_cap.leitos_uti += qt_sus.max(qt_exist);` soma leitos de UTI privados/não-SUS sobre o estoque de atendimento público SUS, e `:1220` grava em `territory_data_provenance` a descrição enganosa `"{} leitos SUS ({} UTI)"` — podendo gerar `leitos_uti > leitos_sus` em municípios com rede mista e inflando artificialmente o headroom hospitalar público.
- **Ação esperada:** Separar explicitamente `leitos_uti_sus` (somando `qt_sus`) de `leitos_uti_total` (ou `leitos_uti_exist`, somando `qt_exist`), corrigir o texto de proveniência para não atribuir leitos privados ao SUS, e impor invariante/check `leitos_uti_sus <= leitos_sus` no ETL/schema.

## 6. Oportunidades de Dados para Elevar a Qualidade Analítica (Bloco C)

1. **Capacidade clínica efetiva & equipamentos críticos no CNES ([cnes.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/cnes.rs#L1006-L1115)):**
   - Ingerir carga horária assistencial real (`qt_carga_horaria_amb` / `qt_carga_horaria_hosp`), tipificação de leitos de UTI (adulto/pediátrico/neonatal) e equipamentos críticos (`rlEstabEquipamento`: ventiladores, tomógrafos, diálise) para medir vazão clínica real além da contagem nominal de vínculos/estabelecimentos.
2. **Saneamento como infraestrutura acoplada e estoque operacional no SINISA 2023 ([ibge_munic_sinisa_s2id.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ibge_munic_sinisa_s2id.rs#L1453-L1580)):**
   - Extrair índices de **perdas na distribuição de água**, **intermitência/paralisações de abastecimento**, **coleta com tratamento efetivo de esgoto** e **capacidade de reservação** para detectar gargalos físicos antes do colapso sanitário.
3. **Caixa líquida pós-LRF art. 42 & passivos em Restos a Pagar no SICONFI ([siconfi.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/siconfi.rs#L725-L909)):**
   - Conectar **RGF Anexo 5** (*Disponibilidade de Caixa Líquida*, discriminando restos a pagar vinculados antes e depois do art. 42 da LRF) e **RREO Anexo 07** (*Demonstrativo dos Restos a Pagar*) para distinguir saldo contábil de caixa livre real para absorver choques.
4. **Severidade causal e desfechos humanos desagregados no S2iD ([ibge_munic_sinisa_s2id.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ibge_munic_sinisa_s2id.rs#L961-L1030)):**
   - Preservar classificação **COBRADE** / `Grupo_de_Desastre`, manter **`DH_MORTOS`** estritamente separado de desalojados/desabrigados/afetados, e reter granularidade mensal/diária da ocorrência para não diluir eventos agudos em médias anuais.
