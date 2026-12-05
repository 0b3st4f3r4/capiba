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
