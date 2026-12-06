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
