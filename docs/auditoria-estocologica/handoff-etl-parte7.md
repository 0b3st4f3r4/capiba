# Handoff ETL — Parte VII (*The Superposed Aim*, Caps. `93`–`99`)

**Destinatário:** Swarm de Enriquecimento do Lake / ETL (`crates/capiba-etl/src/connectors/`)  
**Regras invariantes deste handoff:**
1. **Zero-PII estrito:** somente agregados municipais (`ibge7`) / UF / CNPJ raiz ou completo de pessoa jurídica / cadastros públicos de equipamentos e transferências. Jamais gravar nomes/CPFs de beneficiários, crianças, custodiados ou vítimas.
2. **Isolamento dos eixos oficiais:** toda nova fonte em **Fase 7B** entra exclusivamente fora de `s_vital_ppm`, `s_epi_ppm` e `s_gov_ppm` (camada diagnóstica, proveniência ou atributos estruturais), preservando `Inapplicable` vs `MeasuredZero` vs `ApplicableUnknown`.
3. **Deduplicação estrita:** todo item abaixo foi verificado contra os 34 conectores atuais e contra `handoff-etl-parte2.md`..`handoff-etl-parte6.md`.

---

## §1 — Unidade VII.1 (`part-vii-introduction.md` + `Cap. 93`: Pré-Selo, Amputação de Universo & Resgate Multi-Lista)

### Fase 7A — Bugs em Conectores Existentes

1. **`[P1 | Anti-Amputação SUS sem Inflar UBS]` `crates/capiba-etl/src/connectors/cnes.rs:80-145, 871-918, 1115-1308`**
   - **Achado:** Tanto a ingestão online quanto o processamento bulk em `cnes.rs:890` descartam incondicionalmente estabelecimentos privados **`CONCLA 2xxx`** antes de `unit_to_mun`, ainda que `cnes.rs:1115-1157` já compute `sus_eligible_units`. Com isso, hospitais filantrópicos/privados contratados, UTIs SUS conveniadas e clínicas de hemodiálise desaparecem de `cnes_leitos_sus` / `cnes_leitos_uti_sus` (*"subcontracted wards"* de `93:21`) sem sequer registrar quantos estabelecimentos foram filtrados.
   - **Cuidado contra regressão (arbitrado via `@cross-verifier` + DeepSeek):** Liberar `2xxx` em bloco inflaria clínicas privadas puras e `"policlinica"` mapeada para `"ubs"` (`:101`).
   - **Correção especificada:**
     - Preservar `CONCLA 2xxx` apenas quando atender à regra restrita: `(qt_sus > 0)` (leitos/equipamentos críticos SUS) **OU** vínculo SUS explícito restrito a `tp_unidade ∈ {5, 7, 20, 21, 36, 39, 62, 70, 73}` (hospital geral/especializado, UPA/pronto-socorro, CAPS, terapia renal substitutiva);
     - **Proibir** explicitamente `tp_unidade == 22` (consultório isolado) e **proibir** mapeamento de `2xxx` para `facility_type = "ubs"`;
     - Gravar sob `managing_sphere = "private_sus_contracted"` e registrar no resumo/proveniência a contagem de registros `2xxx` excluídos por ausência de atendimento SUS.

2. **`[P2 | Proveniência & Idempotência Espacial]` `crates/capiba-etl/src/connectors/facility_geo.rs:550-635`**
   - **Achado:** `WHERE pf.lat IS NOT NULL AND pf.lon IS NOT NULL` silencia equipamentos sem coordenadas (concentrados em zonas rurais e periferias) antes de `facilities_checked` (`:631`), e o `UPDATE` em `:609` sobrescreve `public_facilities.updated_at` com o instante do *spatial join*.
   - **Correção especificada:** Expor `facilities_missing_coords` e `facilities_invalid_coords` em `FacilityGeoReport` (refletido na proveniência sem inventar coordenadas) e remover a sobrescrita de `public_facilities.updated_at` durante o *spatial join*.

3. **`[P2 | Integridade Taxonômica SUAS]` `crates/capiba-etl/src/connectors/suas.rs:1, 34-84, 360-402`**
   - **Achado:** O conector atual omite *Unidades de Acolhimento* e, quando o CSV não traz coluna `tipo`, coage qualquer unidade desconhecida para `default_kind` (`"CRAS"`).
   - **Correção especificada:** Nunca coagir tipologia ausente/desconhecida para `"CRAS"`; mapear explicitamente como tipo não classificado/`pending_classification` e manter contagem segregada sem contaminar contadores de CRAS/CREAS.

### Fase 7B — Oportunidades de Novos Dados Abertos (`Zero-PII`, `ibge7`, fora dos eixos)

1. **`[P1]` MDS/SAGI — Censo SUAS: Unidades de Acolhimento Institucional (`abrigos`, casas-lar, ILPIs, repúblicas)**
   - **Acesso:** CSV anual aberto (MDS/SAGI Datawarehouse / Dados Abertos Assistência Social, sem chave de API), granularidade nativa **`ibge7`**.
   - **Valor estocológico:** Resgata exatamente a camada omitida de unidades terceirizadas/conveniadas de acolhimento (`93:21`, *not-askable* em fluxos burocráticos comuns) separando gestão pública vs entidade conveniada, vagas e faixa etária atendida.
   - **Regra obrigatória Zero-PII & Segurança Física:** **NUNCA** geocodificar ou publicar coordenadas/endereços de unidades sigilosas (especialmente casas-abrigo de mulheres em situação de violência doméstica e acolhimento de C&A); manter **estritamente** no agregado municipal `ibge7`.

2. **`[P2]` IBGE Censo 2022 — Domicílios Coletivos (`SIDRA` tabela `N6`/`ibge7`)**
   - **Acesso:** API SIDRA aberta (`N6` = município, sem chave de API).
   - **Valor estocológico:** Denominador independente oficial para moradores em asilos/ILPIs, abrigos, hotéis sociais e estabelecimentos coletivos (`93:48-60`).
   - **Regra de isolamento:** Manter em indicador diagnóstico próprio; **nunca** somar a `populacao_total` nem misturar com `SISDEPEN` (risco de dupla contagem entre população prisional/abrigo no Censo e registros administrativos setoriais).

3. **`[P2]` SENAPPEN / MJSP — `SISDEPEN` (Levantamento Nacional de Informações Penitenciárias)**
   - **Acesso:** CSV/XLSX semestral aberto (Dados Abertos MJSP/SENAPPEN, sem chave de API).
   - **Valor estocológico:** Exposição institucional estrutural de estrato tipicamente *Not askable* (`capacidade`, `população carcerária`, `superlotação`, `% presos provisórios` e indicadores agregados de custódia), estritamente **fora de `s_vital_ppm`**.
   - **Caveat obrigatório de granularidade:** O `ibge7` das planilhas por unidade corresponde ao **município-sede do estabelecimento prisional**, não ao município de origem dos custodiados — rotular explicitamente essa semântica para evitar má-atribuição causal ao município-sede (e marcar municípios sem unidade como `Inapplicable` / estrato estadual agregado).

4. **`[PODA EXPLÍCITA — NÃO COLETAR]` CNJ `SNA` (Sistema Nacional de Adoção e Acolhimento)**
   - **Motivo:** Granularidade por **comarca judiciária** ($\ne$ `ibge7`, exigindo partição jurisdicional frágil) combinada com contagens pequenas ($n < 5$) que elevam o risco de reidentificação indireta (Zero-PII) de crianças e adolescentes; o estoque municipal seguro de acolhimento já é coberto com `ibge7` nativo pelo **Censo SUAS: Unidades de Acolhimento**.

---

## §2 — Unidade VII.2 (`Cap. 94`: Viés de Suporte, Truncamento & *Pushforward* Fiscal/Climático)

### Fase 7A — Bugs em Conectores Existentes (100% inéditos, deduplicados)

1. **`[P1 | Apagamento de Pico & Intervalo Invertido]` `crates/capiba-etl/src/connectors/infodengue.rs:130-165, 316-370`**
   - **Achado:** O conector já decodifica `SE = YYYYWW` (sem bug `%Y-%W`) e marca as 4 últimas semanas com `is_provisional` (`:161-164`), mas `:316-319` reduz as 52 semanas do ano à **última semana (`W52`/provisória)** via `snapshots_by_year.insert(pt.reference_year, pt)`, apagando o pico epidêmico e o acumulado anual sob revisão retroativa; além disso, `:139-140` não valida `casos_est_min <= casos_est_max`.
   - **Correção especificada:**
     - Persistir acumulado anual observado (excluindo a cauda provisória em safras fechadas) e pico anual de nível de alerta (`1..=4`, `ScaleKind::Ordinal`), mantendo o snapshot semanal mais recente em chave separada;
     - Rejeitar ou marcar em quarentena séries/pontos com `casos_est_min > casos_est_max`.

2. **`[P1 | Falsa Censura à Esquerda de Zeros Absolutos SIDRA]` `crates/capiba-etl/src/connectors/registro_civil.rs:4-9, 44-59, 336-360`**
   - **Achado:** O conector consome exclusivamente 3 contagens SIDRA (`2609/217` nascidos vivos, `2684/223` óbitos totais e infantis `< 1a`, com proteção `births >= 100.0` em `:351`), mas `:49-51` descarta `"-"` (zero absoluto na convenção oficial do IBGE SIDRA) como `None` junto com `".."`, `"..."` e `"X"`, ocultando municípios que mediram `0` óbitos infantis.
   - **Cuidado contra regressão (`E2`):** `"-"` significa zero absoluto apenas em colunas de **contagem** — nunca aplicar zero-fill em colunas de taxa/proporção (onde `"-"` indica não aplicável) e proteger eventuais razões YoY contra divisão por zero (`y_prev > 0`).
   - **Correção especificada:** Introduzir helper explícito `parse_sidra_count_value` mapeando `"-"` para `Some(0.0)` (`MeasuredZero`) **estritamente para contagens**, mantendo `".."` / `"..."` / `"X"` como `None`.

3. **`[P2 | Descarte de Municípios Defasados por Competência Parcial]` `crates/capiba-etl/src/connectors/anatel.rs:251-265`**
   - **Achado:** No formato longo, `by_ym_ibge.remove(&best_ym)` elimina 100% dos municípios cujas operadoras só reportaram `best_ym - 1` assim que uma única linha publica um mês mais recente parcial.
   - **Correção especificada:** Sem limiar mágico (`80%` rejeitado na arbitragem por introduzir viés seletivo contra municípios pequenos/remotos); resolver o último `(yr, mes)` reportado **por município** dentro do ano, gravando `reference_period = "YYYY-MM"` e `is_provisional = 1` nas competências parciais/defasadas.

### Fase 7B — Oportunidades de Novos Dados Abertos (`Zero-PII`, `ibge7`, fora dos eixos)

1. **`[P1]` STN / Tesouro Transparente — `SADIPEM / PVL` (Pleitos de Operações de Crédito e Garantias)**
   - **Acesso:** JSON aberto sem chave (`apidatalake.tesouro.gov.br/ords/sadipem/tt/pvl`), chave nativa `cod_ibge` (`ibge7`), Zero-PII.
   - **Valor estocológico:** Captura o *pipeline* de obrigações de crédito, garantias da União, AROs e pleitos **indeferidos/arquivados** antes do vencimento financeiro (`94:29`).
   - **Regra obrigatória de isolamento:** **PROIBIDO** somar ou fundir com `SICONFI RGF DCL` ou `reserve_i64` (evitar dupla contagem e mismatch mensal × quadrimestral); gravar exclusivamente em selo diagnóstico lateral separando pleitos `deferidos` vs `indeferidos`.

2. **`[P2]` IBGE — `PAM` (Produção Agrícola Municipal, SIDRA `agregados/5457`: Área Plantada × Área Colhida)**
   - **Acesso:** API SIDRA aberta (`N6` `ibge7`, sem chave), Zero-PII.
   - **Valor estocológico:** Mede perda física agrícola `(area_plantada - area_colhida) / area_plantada` (guarda `area_plantada > 0`) nos 5.570 municípios, resgatando choques climáticos rurais onde não há pluviômetro (`94:19, 65`).
   - **Regra de maturidade:** Marcar a última safra preliminar com `is_provisional = 1`, estritamente fora de `s_vital_ppm`.

3. **`[P3 — opcional]` BACEN — `SICOR / PROAGRO` (API Olinda BCB)**
   - **Acesso:** OData JSON aberto sem chave, agregado por `ibge7`, Zero-PII.
   - **Escopo estritamente restrito:** Uso exclusivo para **auditoria cruzada `T3 × T6`** de indenizações atuariais rurais contra decretos autodeclarados do `S2iD` e perdas em `IBGE PAM` — **PROIBIDO** entrar em `m_vital` ou em indicadores de solvência pública municipal (crédito rural privado tem universo e defasagem alheios ao ente público).
