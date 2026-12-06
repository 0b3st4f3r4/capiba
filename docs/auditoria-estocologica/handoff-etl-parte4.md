# Handoff para o 2º Swarm de ETL — Parte IV (The Framework: Caps. 42–50)

> **Escopo:** Achados tri-família inéditos verificados em conectores e oportunidades de enriquecimento de dados da **Parte IV** (`DEC-070`+).  
> **Nota de fronteira:** A auditoria principal não edita `crates/capiba-etl/src/connectors/` — os bugs abaixo ficam sob responsabilidade do 2º Swarm de ETL. Duplicatas já registradas em [handoff-etl-parte2.md](handoff-etl-parte2.md) (`DEC-054`: `cnes.rs:1035, 1220` leitos UTI privados e `cnes.rs:1042-1079` carga horária SUS) não são repetidas como novas.

---

## 1. Bugs Verificados em Conectores — Bloco Cap. 42 (`DEC-070`)

### 1.1 `[P1/ETL-BUG INÉDITO]` CNES (`cnes.rs:111-119, 745-753, 936-942, 984`): exclusão sistemática de Santas Casas / hospitais filantrópicos SUS (`nat_jur 3xxx`)
- **Onde:** [cnes.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/cnes.rs#L111-L119) (`infer_cnes_services_sphere`), [cnes.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/cnes.rs#L745-L753) (`infer_bulk_cnes_sphere`) e `:936-942, 984`.
- **Problema (Cap. 42 §1.1 — *Arquivo Mutilado*, $\rho_{R,Y} < 0$):**
  1. Na API CNES (`:116-118`), o comentário afirma aceitar *"entidade sem fins lucrativos SUS"*, mas o filtro exige `nat != "1" && !(atende_sus == "S" && nat.starts_with('1'))`. Na tabela CONCLA/IBGE, entidades sem fins lucrativos são **`3xxx`** (ex.: `3069` Fundação Privada, `3999` Associação Privada / Santas Casas, IMIP), nunca `1xxx`.
  2. No Bulk ZIP nacional (`:749-753, 936-942, 984`), `infer_bulk_cnes_sphere` exige `nat.starts_with('1')` ou `CO_ESFERA_ADMINISTRATIVA` pública (`1/2/3/M/E/F`). Como estabelecimentos `3xxx` vêm sem esfera pública explícita em `tbEstabelecimento`, ficam de fora de `unit_to_mun` (`:984`), amputando silenciosamente **100%** dos seus leitos SUS (`rlEstabLeito`) e vínculos profissionais SUS (`tbCargaHorariaSus`) e distorcendo `cnes_leitos_sus` / `cnes_per_100k` em `s_vital_ppm`.
- **Ação esperada:** Aceitar entidades `nat_jur` `3xxx` conveniadas ao SUS — na API quando `atendeSus == "S"`, e no Bulk ZIP mediante presença em `rlEstabLeito` com `qt_sus > 0` ou em `tbCargaHorariaSus` com vínculo SUS (`tp_sus_nao_sus == 'S'`), classificando o vínculo institucional de forma explícita sem misturar rede puramente privada.
- **Nota sobre descoberta de ZIP:** `cnes.rs:1309-1319` já realiza descoberta dinâmica da competência mais recente via `list_ftp_dir_curl` (`:41` funciona apenas como fallback offline).

---

## 2. Oportunidades de Expansão de Dados Públicos (Bloco Cap. 42 — `DEC-070`)

1. **DATASUS SIH/SUS (internações mensais AIH por município) × `cnes_leitos_sus`:**
   - **Objetivo estocológico (Cap. 42 §1.4):** Estimar utilização hospitalar empírica $\rho_t = \mathbb{E}[S_t]/C_t$ (parede hiperbólica de Kingman $\rho_t \to 1^-$).
   - **Guarda de uso:** O SIH/SUS apresenta defasagem oficial de publicação de ~2 meses; deve entrar como sinal estrutural/retrospectivo de saturação de rede, jamais como telemetria sub-minuto de corte imediato.
   - **Adendo Cap. 46 (`DEC-086`):** extrair também quantis de cauda (`P50`, `P90`, `P99`) de dias de permanência/UTI por município (Zero-PII) para detectar sobrecarga convexa ($\Delta_J$) mascarada pela ocupação média.

---

## 3. Bugs Verificados em Conectores — Bloco Cap. 43 (`DEC-074`)

### 3.1 `[P1/ETL-BUG INÉDITO]` Senado Federal (`senado.rs:172-215`): mandatos `'2023-02-01'..'2031-01-31'` fixos + `DO UPDATE` sem datas + acúmulo de suplentes
- **Onde:** [senado.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/senado.rs#L172-L215).
- **Problema (Caps. 38, 43 — horizonte temporal e enquadramento):**
  1. `:178` grava `'2023-02-01'` e `'2031-01-31'` para **todos os 81 senadores**, corrompendo os **54 senadores (`2/3`) eleitos em 2018** (`2019-02-01`..`2027-01-31`): descarta sinais `2019–2022` como pré-posse em `classify_mandate_signals` (`reputation_repo.rs:579`) e manterá ex-senadores ativos até 2031 após fev/2027. A API (`lista/atual.json`) já entrega `Mandato.PrimeiraLegislaturaDoMandato.DataInicio` e `Mandato.SegundaLegislaturaDoMandato.DataFim`.
  2. `:179-183` (`ON CONFLICT(id) DO UPDATE SET`) omite `term_start = excluded.term_start, term_end = excluded.term_end`, impedindo atualização de bancos existentes ou reeleições.
  3. `:183, 210` não desativa mandatos de titulares licenciados ou suplentes substituídos em `legislative_house_id = 'senado-br'`, acumulando `> 3` senadores `'active'` por UF enquanto `:210` grava `3` fixo na proveniência.

### 3.2 `[P2/ETL-BUG INÉDITO]` Mapas Culturais (`mapas_culturais.rs:468-476`): homônimos sem UF
- **Onde:** [mapas_culturais.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/mapas_culturais.rs#L468-L476).
- **Problema:** Quando `rec.uf` falta ou falha, o loop linear casa o 1º município com `normalize_pt_ascii(&m.name) == norm_m` (`break`), atribuindo espaços culturais de municípios homônimos ("Bom Jesus", "Santa Luzia", "São José") ao primeiro estado da lista. Deve exigir unicidade (`matches == 1`) ou descartar como ambíguo.

### 3.3 `[P2/ETL-BUG INÉDITO]` Mapa das OSCs (`oscs.rs:295-319, 690-745`): bônus `lat/lon` contra periferia + ordem de CSV
- **Onde:** [oscs.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/oscs.rs#L295-L319) (`:734-745` já grava corretamente `is_truncated = 1` e `source_total_records`).
- **Problema (Cap. 43 §2.2, §2.5):** `:295-296` soma `+1` em `civic_priority` para `lat/lon` preenchidos e combina com `swap_remove` (`:315`) na capacidade de `200` por município (`:306`) e pré-cadastro em `:690`, favorecendo OSCs centrais geocodificadas sobre associações comunitárias periféricas/rurais. Remover o bônus `lat/lon` e ordenar deterministicamente por `(civic_priority DESC, cnpj ASC)`.

---

## 4. Oportunidades de Expansão de Dados Públicos (Bloco Cap. 43 — `DEC-074`)

1. **SAGI/MDS CadÚnico / Vis Data (famílias em extrema pobreza e cobertura Bolsa Família por município) + IBGE Censo 2022 — População residente em Favelas e Comunidades Urbanas:**
   - **Objetivo estocológico (Cap. 43 §2.5 — trava $T_1 \leftrightarrow T_3$):** Ancorar empiricamente os estratos periféricos em que a probabilidade de registro cívico ($\pi_i$) tende a zero (*Not askable*, complementando a contagem de aglomerados da Tabela `9883`) sem recorrer a imputação heurística.

---

## 5. Bugs Verificados em Conectores — Bloco Cap. 44 (`DEC-078`)

### 5.1 `[P1/ETL-BUG INÉDITO]` TransfereGov Emendas (`amendments.rs:170-272, 375-462`): `MeasuredZero` pós-truncamento, Câmara omitida, `paid_cents = 0` e colisão por sufixo UF
- **Onde:** [amendments.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/amendments.rs#L170-L272) e [amendments.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/amendments.rs#L375-L462) (conector distinto de `cgu_emendas.rs` em `handoff-etl-parte3.md`).
- **Problemas (Cap. 44 — Codd *A-mark* & Identificação Parcial de Manski):**
  1. **Truncamento certificado como `MeasuredZero` (`:196-228, 252-260, 559-578`):** `get_or_fetch_transferegov_bulk` faz `break` silencioso em qualquer erro HTTP/JSON após a página 0 ou ao atingir `80` páginas (`80_000` linhas), armazena o vetor incompleto num `OnceLock` global (`TRANSFEREGOV_BULK_CACHE`), e `fetch_transferegov_emendas_for_city` marca municípios sem match como `OfficialFetchOutcome::MeasuredZero` (`"zero medido, não omissão"`) com `reference_year = Some(2025)` / `fiscal_year = 2024` fixos.
  2. **Omissão dos 513 Deputados Federais (`:379-405`):** filtra apenas `WHERE id LIKE 'mand-sen-%'`, deixando 100% da Câmara dos Deputados (`mand-dep-*`/`mand-cam-*`) com autoria desconectada / mandatos sombra `mand-fed-tg-*` fixos em `2023-02-01..2027-01-31`.
  3. **`paid_cents = 0` literal apesar de endpoint irmão oficial (`:450-458`):** insere `0` fixo em `paid_cents` e omite `paid_cents` no `ON CONFLICT(id) DO UPDATE`, quando o próprio PostgREST do TransfereGov publica desembolsos efetivos em `/transferenciasespeciais/ordem_pagamento_ordem_bancaria_especial` (`valor_ordem_bancaria` por `id_plano_acao`).
  4. **Colisão por sufixo UF & omissão de `cnpj_14` (`:173-179, 244-251`):** `fetch_transferegov_emendas_for_city` ignora `r.cnpj_14`, e `beneficiary_matches_city` aceita `benef_norm.ends_with(&format!(" DE {city_ascii}"))`, misturando municípios da mesma UF com sufixo homônimo (ex.: `Goiás/GO` captura `Valparaíso de Goiás`, `Águas Lindas de Goiás`, etc.). Exigir matching prioritário por `cnpj_14` + prefixo municipal exato.

### 5.2 `[P2/ETL-BUG INÉDITO]` Vinculação Contrato–Equipamento (`contract_links.rs:237-368`): perda de métricas de cobertura/ambiguidade
- **Onde:** [contract_links.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/contract_links.rs#L237-L368).
- **Problema:** `ambiguous_skipped` e contratos sem vínculo permanecem apenas no retorno efêmero `ContractLinkReport` (`:359-368`), sem registro persistente em `official_source_runs` (complementando `facility_linkage_status` no consumidor `ContractAuditOut`, `DEC-075`).

---

## 6. Oportunidades de Expansão de Dados Públicos (Bloco Cap. 44 — `DEC-078`)

1. **TransfereGov Especial — `ordem_pagamento_ordem_bancaria_especial` / `relatorio_gestao_especial` (`api.transferegov.gestao.gov.br/transferenciasespeciais/`):** API aberta sem chave no mesmo host PostgREST já consumido por `amendments.rs`, para substituir `paid_cents = 0` (*A-mark*) por desembolso bancário real (`valor_ordem_bancaria`).

---

## 7. Bugs Verificados em Conectores — Bloco Cap. 45 (`DEC-082`)

### 7.1 `[P2/ETL-BUG INÉDITO]` CadSUAS (`suas.rs:34, 102-117, 410-455, 606, 736-758`): truncamento de paginação + `"measured_zero"` falso
- **Onde:** [suas.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/suas.rs#L34), [suas.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/suas.rs#L102-L117), [suas.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/suas.rs#L410-L455), [suas.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/suas.rs#L606), [suas.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/suas.rs#L736-L758).
- **Problemas (Cap. 45 — Codd *A-mark* & truncamento de arquivo):**
  1. Extrai o total de páginas do *DisplayTag* apenas na página 1 (`next_page`), interrompe a varredura com teto fixo (`120` páginas / `80` detalhes por UF) e congela o resultado incompleto no cache estático.
  2. Para UFs/municípios sem correspondência no recorte truncado, grava `OfficialFetchOutcome::MeasuredZero` sem sinalizar `is_truncated = true`, mascarando truncamento operacional como ausência real de unidades CRAS/CREAS.

### 7.2 Referência cruzada (`DEC-062` / Bloco Cap. 36)
- O ponto `eixo_f_ouvidorias.rs:340` (`max_year >= 2026` / censura & não-adesão CGU Fala.BR) já foi auditado e especificado em [handoff-etl-parte3.md §3.1](handoff-etl-parte3.md#L58-L76); corrigir em conjunto no 2º swarm ETL sem duplicar critério.

---

## 8. Oportunidades de Expansão de Dados Públicos (Bloco Cap. 45 — `DEC-082`)

1. **IBGE Estatísticas do Registro Civil — Tabelas SIDRA de Sub-registro (`Registro Civil × SINASC/SIM`) & razão `registro_civil_nascidos_vivos / sinasc_nascidos_vivos`:**
   - **Objetivo estocológico (Cap. 45 `45:209-222` — captura-recaptura vital sem $\rho_{R,Y}$ sintético):** Quantificar sub-registro empírico de nascimentos e óbitos por município cruzando o Registro Civil com SINASC/SIM, ancorando empiricamente a fração não observada no arquivo vital sem imputar parâmetro de correlação sintético.

---

## 9. Bugs Verificados em Conectores — Bloco Cap. 46 (`DEC-086`)

### 9.1 `[P1/ETL-BUG INÉDITO]` IBGE MUNIC (`ibge_munic_sinisa_s2id.rs:620-652, 710-738`): violação de Stevens, denominador parcial por `Recusa` e inversão `"Inexistente" -> 1.0`
- **Onde:** [ibge_munic_sinisa_s2id.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ibge_munic_sinisa_s2id.rs#L620-L652) e [ibge_munic_sinisa_s2id.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ibge_munic_sinisa_s2id.rs#L710-L738).
- **Problemas (Cap. 46 §5.2 & §5.7.2):**
  1. **Média ordinal proibida de Stevens (`:638-641, 719-736`):** atribui `0.5` arbitrário a `"em elaboracao"` e calcula `(sum / cnt) * 100.0` sobre rubricas ordinais/nominais em `munic_capacidade_institucional_2024_pct` e `munic_capacidade_social_dh_2023_pct`.
  2. **Vies de denominador parcial (`:625-630, 725`):** respostas `"Recusa"`, `"Não informou"` e `"Não aplicável"` retornam `None` e encolhem `cnt` sem quórum mínimo de itens respondidos (ex.: `2` itens válidos positivos em `15` fabricam `100%`).
  3. **Inversão de ausência estrutural (`:632-637`):** em `is_structure_kind == true`, qualquer texto diferente de `"nao possui"` ou `"nao"` retorna `Some(1.0)` — convertendo respostas negativas oficiais como `"Inexistente"`, `"Sem estrutura"` ou `"Não há"` em **`100%` de estrutura presente**.
- **Ação esperada:** Exigir quórum mínimo de itens respondidos, trocar a média cardinal por contagens explícitas (`munic_itens_atendidos` / `munic_itens_respondidos`) mantendo `"em elaboracao"` separado, e corrigir `:632-637` para reconhecer negações oficiais antes de pontuar estrutura presente.

### 9.2 `[P1/ETL-BUG INÉDITO]` SALIC & nota complementar S2iD (`ibge_munic_sinisa_s2id.rs:1021-1029, 1625-1631, 1716-1755, 1776-1883`): truncamento de cauda Pareto + `null -> 0.0`
- **Onde:** [ibge_munic_sinisa_s2id.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ibge_munic_sinisa_s2id.rs#L1776-L1883) (SALIC) e `:1021-1029` (S2iD).
- **Problemas (Cap. 46 §5.4–5.6 — cauda pesada & arquivo truncado):**
  1. **SALIC:** `max_items = 500` default trunca >100k projetos em ordem arbitrária; erro HTTP/JSON faz `break` silencioso gravando `"ingested"` (`is_truncated=false` se `_embedded.total` faltar); `parse_json_num` converte `null -> 0.0`; fixa `is_provisional: false` no ano corrente; e omite linhas de proveniência nos demais municípios da UF. *(Sem repetir `scale_metric_x10000` já em [handoff-etl-parte2.md §1.1](handoff-etl-parte2.md).)*
  2. **S2iD (`:1021-1029`):** `.unwrap_or(0.0)` em `dm`/`pe` converte ausência em `0.0` (`MeasuredZero` — complementar a `handoff-etl-parte3.md §5.4`), e ainda falta persistir o maior evento isolado (`s2id_maior_evento_brl`) para distinguir catástrofe única de pequenas ocorrências.

### 9.3 `[P2/ETL-BUG INÉDITO]` Quantis de Cauda de Contratos (`contract_links.rs:372-464`): mistura plurianual, ausência de quórum e `is_provisional = 0` sob PNCP truncado
- **Onde:** [contract_links.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/contract_links.rs#L372-L464) (`compute_contract_tail_quantiles_tx`, complementar ao §5.2 sobre `:237-368`).
- **Problemas (Cap. 46 §5.4, §5.7.1):** soma e agrega contratos de múltiplos anos em um único `vals` gravado com `reference_year = max(yr)`, calcula `P90`/`P99`/`max_share_pct` mesmo para `n = 1` (contradizendo `MIN_CONTRACTS_FOR_CONCENTRATION = 5`), e grava `is_provisional = 0` fixo mesmo quando `pncp_contracts` possui `is_truncated = 1` em `territory_data_provenance`.

### 9.4 `[P2/ETL-BUG INÉDITO]` INPE BDQueimadas (`ipea_inpe.rs:289-325, 480-509`): sobrescrita mensal apaga o pico sazonal anual
- **Onde:** [ipea_inpe.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ipea_inpe.rs#L289-L325) e [ipea_inpe.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ipea_inpe.rs#L480-L509) (distinto de `AQUA_M-T`/`-999` já em [handoff-etl-parte3.md §3.2](handoff-etl-parte3.md)).
- **Problema:** `sync_ipea_inpe_db` ingere apenas 1 mês por execução (`candidate_inpe_year_months`) e faz `ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE`, apagando o pico sazonal seco (ago–out) ao rodar na estação chuvosa e selando `is_provisional = false` em janeiro para dezembro isolado (`:500`).

---

## 10. Oportunidades de Expansão de Dados Públicos (Bloco Cap. 46 — `DEC-086`)

1. **CEMADEN (Alertas Geo-Hidrológicos Municipais) × ANA HIDROWEB / SNIRH (Cotas Fluviométricas e Eventos Extremos):**
   - **Objetivo estocológico (Cap. 46 §5.4–5.6):** Medir eventos hidrológicos extremos de cauda pesada ($\alpha \le 2$) diretamente na fonte hidrometeorológica, sem depender exclusivamente de decretação/homologação política tardia no S2iD.

---

## 11. Bugs Verificados em Conectores — Bloco Cap. 47 (`DEC-090`)

### 11.1 `[P1/ETL-BUG INÉDITO]` SICONFI DCA (`siconfi.rs:850, 859-915`): mistura de `"Saldo do Exercício Anterior"` e truncamento de valores grandes no parser JSON
- **Onde:** [siconfi.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/siconfi.rs#L850) (`json_value_to_cents`) e [siconfi.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/siconfi.rs#L859-L915) (`sync_siconfi_dca_i_ab_db`).
- **Problemas (Cap. 47 — distinção entre reserva líquida real $R_t$ e saldo contábil anterior / parsing sem perda):**
  1. `sync_siconfi_dca_i_ab_db` aceita linhas de Ativo Financeiro sem rejeitar `"Saldo do Exercício Anterior"` na descrição de conta/cod_conta, podendo contaminar `reserve_i64` corrente com saldo defasado de exercício encerrado (especialmente onde DCA traz linhas de abertura/restos históricos).
  2. `json_value_to_cents` (`:850`) avalia `v.as_f64()` antes de formatar string decimal em JSON numérico grande, expondo perda de precisão / arredondamento IEEE-754 antes de converter para centavos inteiros.
- **Ação esperada:** Filtrar explicitamente `"saldo do exercicio anterior"` (normalizado sem acento/caixa) em `sync_siconfi_dca_i_ab_db` e priorizar representação textual exata (`v.as_str()` / `v.to_string()` em inteiros/decimais exatos antes de `as_f64()`) em `json_value_to_cents` com testes unitários cobrindo centavos e grandes ordens municipais.

### 11.2 `[P2/ETL-BUG INÉDITO]` IPCA BCB/SIDRA (`ipca.rs:144-169, 222-265`): rollover de janeiro (`chosen_m < 12`) e transição pré-Real (1994)
- **Onde:** [ipca.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ipca.rs#L144-L169) e [ipca.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ipca.rs#L222-L265).
- **Problemas (Cap. 47 — indexação temporal real vs. nominal):**
  1. Na troca de ano em janeiro (`chosen_m < 12`), a ancoragem pode tomar o índice parcial sem ajustar o encerramento de dezembro do exercício anterior quando a série mais recente ainda não fechou `m == 12`.
  2. Documentar e bloquear deflação automática pré-julho/1994 sem conversão monetária explícita (URV/Cruzeiro Real -> Real).

---

## 12. Oportunidades de Expansão de Dados Públicos (Bloco Cap. 47 — `DEC-090`)

1. **ANEEL Dados Abertos (`DEC` & `FEC` por Município / Conjunto Elétrico):**
   - **Objetivo estocológico (Cap. 47 — margem vital energética e tempo de recuperação empírico $\mathrm{TTR}_{\mathrm{elec}}$ em campo):** Capturar Duração Equivalente de Interrupção (`DEC`) e Frequência Equivalente de Interrupção (`FEC`) oficiais da ANEEL para parametrizar empiricamente o custo de indisponibilidade/corte de carga (`c_imp` e risco de *brownout* no `SolarWatchdogEngine` / resiliência territorial) sem recorrer a constantes nominais arbitradas.

---

## 13. Bugs Verificados em Conectores — Bloco Cap. 48 (`DEC-094`)

### 13.1 `[P1/ETL-BUG INÉDITO]` Compras.gov PNCP 14.133 (`compras_pgfn_tcu.rs:54, 469-475`): Pregão Eletrônico (`6`) contado como Dispensa
- **Onde:** [compras_pgfn_tcu.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/compras_pgfn_tcu.rs#L54) e [compras_pgfn_tcu.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/compras_pgfn_tcu.rs#L469-L475) (`sync_compras_gov_14133_db`).
- **Problema (Cap. 48 §7.7.3 — reclassificação e falsificação do indicador de exceção competitiva):** `COMPRAS_GOV_MODALIDADES` varre códigos **PNCP** (`6 = Pregão, 8 = Dispensa, 9 = Inexigibilidade, 4 = Concorrência`), porém `:472` filtra `i.codigo_modalidade == Some(6) || normalize_pt_ascii(&i.modalidade_nome).contains("dispensa")` (usando o código `6` do SIASG legado). Como consequência, **todo Pregão Eletrônico** capturado na API PNCP 14.133 infla `compras_gov_14133_dispensas_qtd`.
- **Ação esperada:** Priorizar correspondência em `normalize_pt_ascii(&i.modalidade_nome).contains("dispensa")` quando `modalidade_nome` não estiver vazio e usar fallback `Some(8)` (código PNCP oficial de Dispensa) quando o nome vier ausente, mantendo cobertura específica em teste unitário do parser. *(Nota: os quantis/modalidades PNCP 14.133 já existem aqui — não duplicar em `pncp.rs`.)*

### 13.2 `[P1/ETL-BUG INÉDITO]` TCM-BA (`tce_captura.rs:1798-1895`): resposta parcial `1/12` meses grava `is_truncated = false`
- **Onde:** [tce_captura.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/tce_captura.rs#L1798-L1895) (`sync_tcm_ba_db`).
- **Problema (Cap. 48 — validade de medição & captura-recaptura PNCP × TCM-BA):** O loop dispara 12 consultas mensais (`/api/licitacao`) e 4 trimestrais (`/api/despesa`); se 11 meses e os 4 trimestres falharem e apenas 1 mês responder HTTP `200`, `any_http_ok = true` (`:1818, 1838`) grava soma anual subestimada com `is_truncated: false` (`:1879`) e status `"ingested"` / `"measured_zero"` (`:1890`).
- **Ação esperada:** Contabilizar janelas esperadas vs. respondidas (`failed_slices > 0`) para marcar `is_truncated = true` e bloquear emissão de `"measured_zero"` sempre que qualquer fatia mensal/trimestral esperada tiver falhado.

### 13.3 `[P2/ETL-BUG INÉDITO]` Querido Diário (`eixo_f_ouvidorias.rs:813, 847, 853, 868-872`): `2026` fixo, escala não checada e `"measured_zero"` sem scraper OKBR
- **Onde:** [eixo_f_ouvidorias.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/eixo_f_ouvidorias.rs#L813-L872) (`persist_querido_diario_db`).
- **Problemas:**
  1. `ref_year = 2026_i64` (`:813`) e `"2026"` (`:853`) estão fixos em código em vez de derivar da data corrente / `availability_date`.
  2. Usa `scale_metric_x10000` (`:847`) em vez de `checked_scale_metric_x10000`.
  3. Municípios sem raspador voluntário da OKBR (`city.level == 0 && city.total_urls == 0`) recebem `"measured_zero"` (`:871`), confundindo ausência de cobertura de coletor com inexistência de Diário Oficial — o status canônico em [postgres_adapter/territory.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/postgres_adapter/territory.rs#L3003) é `"connector_pending"`.

---

## 14. Oportunidades de Expansão de Dados Públicos (Bloco Cap. 48 — `DEC-094`)

1. **INEP — Taxa de Participação no SAEB + Taxas de Rendimento / Fluxo Escolar (Aprovação, Reprovação e Abandono — dados abertos sem chave):**
   - **Objetivo estocológico (Cap. 48 §7.7.2 — análogo brasileiro de TAAS × NAEP contra *teaching-to-the-test* e exclusão seletiva):** Cruzar `taxa_participacao_saeb` e fluxo escolar por município/escola com o IDEB para detectar retenção/exclusão estratégica de alunos no dia da avaliação (`taxa_participacao < 80%`) ou aprovação automática descolada de proficiência, exposto **estritamente como selo diagnóstico lateral fora de `s_epi_ppm`** (para evitar que o próprio auditor vire alvo de Goodhart).

---

## 15. Bugs Verificados em Conectores — Bloco Cap. 49 (`DEC-098`)

> **Nota transversal INEP -> Store (Anti-Wald, `DEC-032(a)`):** O conector [inep.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/inep.rs#L303-L351) já grava corretamente `operational_status` em 100% do `metadata_json` das escolas (`ativa`, `paralisada`, `extinta`), mas o consumidor no store ([official_index.rs:691](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/official_index.rs#L691) e [postgres_adapter/territory.rs:855](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/postgres_adapter/territory.rs#L855)) soma todas as escolas sem filtrar `operational_status`. Esse filtro JSON-safe entrará na **Wave 4C** no próprio store.

### 15.1 `[P1/ETL-BUG INÉDITO]` Câmara dos Deputados (`camara.rs:240, 285-295, 320-324, 378-392, 455`): deputados licenciados/cassados nunca desativados e corte silencioso em `page >= 20`
- **Onde:** [camara.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/camara.rs#L240) e [camara.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/camara.rs#L285-L392).
- **Problemas (Cap. 49 — roteamento algedônico e precisão de mandato em exercício):**
  1. `ON CONFLICT(id) DO UPDATE SET ... active = 1` (`:294`) e upsert em `mandates` (`:384`) **nunca desativam ou encerram** deputados que deixaram a lista ativa da 57ª legislatura (licença, renúncia, cassação ou troca por suplente), acumulando `> 513` mandatos ativos simultaneamente.
  2. O loop HTTP para em `page >= 20` (`:240`) sem propagar `is_truncated = true`, e `:455` grava `reference_year = Some(2026)` fixo.
- **Ação esperada:** Só desativar (`active = 0`) gabinetes/mandatos da legislatura ausentes de `seen_ids` quando `!is_truncated` e **estritamente escopado ao `uf_filter` ativo** (para não apagar os demais 26 estados quando sincronizar apenas 1 UF!), propagar `is_truncated` se atingir teto de páginas e derivar `reference_year` da data efetiva.

### 15.2 `[P2/ETL-BUG INÉDITO]` CKAN Federado (`ckan_federated.rs:21, 256-269, 291-315, 371-422, 458`): `status_show` gravando `"ingested"` com 0 registros e cache corrompido
- **Onde:** [ckan_federated.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ckan_federated.rs#L256-L458).
- **Problemas:**
  1. Quando `datasets_count == None` no fallback `status_show`, grava `"ingested"` com `records_count = 0` (`:373, 414-416`).
  2. O cache (`:256-269`) grava qualquer endpoint fallback sob `{slug}_package_search.json` e ao recarregar fabrica URL `package_search?rows=0` (`:262`).
  3. Usa `scale_metric_x10000` sem verificação de finitude/faixa (`:388, 458`).

---

## 16. Oportunidades de Expansão de Dados Públicos (Bloco Cap. 49 — `DEC-098`)

1. **MTE / SIT — "Lista Suja" do Trabalho Análogo à Escravidão (`cadastro_de_empregadores.csv`, aberto sem chave):**
   - **Objetivo estocológico (Cap. 49 §8.3.1 — responsabilidade corporativa e *clawback* contra exportação de risco trabalhista):** Cruzar por `cnpj_root_8` (ou CPF mascarado/PJ empregador) contra `contractors` do PNCP em `contract_links.rs`, complementando CEIS/CNEP/CEPIM da CGU com **Zero PII de trabalhadores**.
2. **MDHC — Dados Abertos Disque 100 & Ligue 180 (agregados municipais por `ibge7` e grupo vulnerável, sem chave):**
   - **Objetivo estocológico (Cap. 49 §8.2.2 + `DEC-033` + `privacy.rs:12`):** Contrastar volume agregado municipal (100% Zero-PII) de denúncias nacionais de violação contra crianças/idosos/mulheres frente à capacidade instalada de Conselhos Tutelares (`SIPIA`) e CREAS (`SUAS`), identificando descompassos silenciosos de canal local.

---

## 17. Bugs Verificados em Conectores — Bloco Cap. 50 / Fechamento Parte IV (`DEC-102`)

### 17.1 `[P1/ETL-BUG INÉDITO]` IBGE Contas / Agregados Municipais (`outcomes.rs:325, 361, 415, 545, 575, 617, 629, 645, 703-705, 768, 784`): PIB `2021` dividido por População `2022` e *circuit-breaker* silencioso
- **Onde:** [outcomes.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/outcomes.rs#L545-L784).
- **Problemas:**
  1. `source_name` diverge entre o último ano persistido (`:325, 361`) e a série histórica (`:768, 784`), enquanto PIB `2021` é dividido por população `2022` (`:545, 639`) sobrescrevendo o mesmo `source_name` oficial (`:617` vs `:415`).
  2. `:575, 629, 645` chamam `scale_metric_x10000` sem `checked_scale_metric_x10000`.
  3. O *circuit breaker* em `:703-705` executa `break` abandonando os chunks restantes sem gravar `"source_unavailable"` nem `is_truncated = true`.

### 17.2 `[P2/ETL-BUG INÉDITO]` Anatel (`anatel.rs:531-536, 579, 601, 627, 648, 668`): `is_provisional` da banda larga fixa copiado para telefonia móvel
- **Onde:** [anatel.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/anatel.rs#L531-L668).
- **Problema:** Um único flag `is_prov = !ref_period.ends_with("-12")` calculado a partir de `fixa_stats.period` é gravado nos 3 indicadores de telefonia móvel (`:627, 648, 668`), rotulando erroneamente safra fechada/provisória quando banda larga fixa e telefonia móvel publicam competências distintas.

### 17.3 `[P2/P1 Codd ETL-BUG INÉDITO]` IBGE Censo 2022 Faixas Etárias (`ibge.rs:243-251, 300-321`): lote `N6[all]` grava `0` crianças `0–17` como `"measured_zero"` e bloqueia *fallback* individual
- **Onde:** [ibge.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/ibge.rs#L243-L321) (`fetch_ibge_censo2022_ages`).
- **Problema (Freio 1 Codd):** Quando a célula no lote `N6[all]` vem `"..."`/`"X"` ou ausente do `batch_map`, `:248` descarta (`val_num > 0.0`) e `:314` retorna imediatamente `OfficialFetchOutcome::MeasuredZero` (`0` crianças de `0–17` anos no município inteiro — demograficamente impossível!) em vez de cair para o *fallback* HTTP individual da linha `:324` / `"applicable_unknown"`.

---

## 18. Oportunidades de Expansão de Dados Públicos (Bloco Cap. 50 — `DEC-102`)

1. **ATRICON / Tribunais de Contas — Radar Nacional da Transparência Pública (PNTP, `radardatransparencia.atricon.org.br`, aberto sem chave):**
   - **Objetivo estocológico (Cap. 50 §9.2.2 — *Hoop tests* externos e anti-autocertificação para Eixo F):** Auditoria externa colegiada baseada em critérios essenciais não-compensatórios de transparência ativa em todas as prefeituras e câmaras municipais brasileiras, evitando que `s_gov` dependa apenas de auto-declaração ou scraping parcial.
2. **FNDE / MEC — SIMEC Obras 2.0 (CSV aberto sem chave, `simec.mec.gov.br` / `dados.gov.br`):**
   - **Objetivo estocológico (Cap. 50 §9.2 — Dataset canônico de *Process Tracing* — Família 5):** Situação física de creches e escolas (`Paralisada` / `Inacabada` / `Em Execução`), `%` execução física × `%` repasse financeiro e CNPJ da construtora por `ibge7`, conectando ponta a ponta repasse federal -> contrato `PNCP` -> escola `INEP` -> vistoria cidadã `S3*`.
