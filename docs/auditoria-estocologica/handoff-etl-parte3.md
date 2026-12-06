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
