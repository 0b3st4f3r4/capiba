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

---

## §3 — Unidade VII.3 (`Cap. 95`: Gargalo Cognitivo, Filas Censuradas & Capacidade Operacional)

### Fase 7A — Bugs em Conectores Existentes (100% inéditos, deduplicados)

1. **`[P1 | Cegueira de Fila Censurada na LAI]` `crates/capiba-etl/src/connectors/eixo_f_ouvidorias.rs:1486-1600`**
   - **Achado:** Enquanto o agregador Fala.BR Ouvidoria no mesmo arquivo (`:462-483`) já grava `falabr_manifestacoes_abertas`, `falabr_taxa_censura_pct` e `falabr_manifestacoes_atrasadas`, `upsert_lai_metrics_for_territory_db` emite apenas `lai_pedidos_total`, `lai_taxa_atendimento_pct`, `lai_negativas_sigilo_pct` e média aritmética simples `lai_tempo_medio_resposta_dias` sobre pedidos já respondidos — ocultando filas reprimidas sem resposta e cauda longa (*Kingman queue blindness*, `95:35-45`).
   - **Correção especificada (com guardrails `C1`):**
     - Emitir `lai_pedidos_abertos` e `lai_taxa_censura_pct` usando `respondidos + abertos` no denominador total;
     - Emitir `lai_pedidos_acima_30d` aplicando o limiar estatutário conservador **`> 30 dias`** (`20d` ordinário + `10d` de prorrogação da Lei 12.527/2011 art. 11 §§ 1º–2º);
     - Emitir `lai_tempo_p90_resposta_dias` estritamente quando `count_response_days >= 10` (sem *pooling* sintético).

2. **`[P1 | Truncamento Silencioso de Ordens Bancárias]` `crates/capiba-etl/src/connectors/amendments.rs:307-377`**
   - **Achado:** Em `fetch_ordem_bancaria_totals` (`:307-328`), erro HTTP intermediário (`break;` em `:315, 318, 321`) ou saturação do teto `TRANSFEREGOV_MAX_PAGES * 4` (`:309`) retorna mapa `paid_by_plano` parcial sem propagar `is_complete = false` para `BulkPageAccumulator` (`:377`), gravando `paid_cents = 0` com `is_truncated = false`. Além disso, `fetch_ordem_bancaria_for_planos` (`:338-348`) consulta lotes de 50 `plano_ids` em página única sem loop de `offset`.
   - **Correção especificada (com guardrails `C2`):**
     - Retornar `(HashMap<String, i64>, bool)` em ambas as funções, marcando `ob_complete = false` tanto em erro HTTP/JSON quanto ao atingir o teto de páginas (`TRANSFEREGOV_MAX_PAGES * 4`);
     - Paginar `offset` dentro de cada lote de 50 planos até `n < page_size` e propagar `acc.is_complete &= ob_complete`;
     - Manter segregação estrita contra dupla contagem entre Ordens Bancárias e Emendas Pix.

### Fase 7B — Oportunidades de Novos Dados Abertos (`Zero-PII`, `ibge7`, fora dos eixos)

1. **`[P1]` IBGE `MUNIC` — Módulo `Recursos Humanos / Pessoal Ocupado`**
   - **Acesso:** XLSX/CSV aberto IBGE sem chave, granularidade nativa `ibge7`, Zero-PII (distinto de `MUNIC Conselhos` já registrado em `parte6`).
   - **Valor estocológico:** Proxy empírico direto da capacidade administrativa ($C_{\mathrm{human}}$) e da rotatividade/precarização de quadro ($W_{\mathrm{allostatic},t}$, `95:27, 89`).
   - **Guardrails obrigatórios (`C3`):** Carimbar o **`reference_year` exato** da edição do suplemento (proibido combinar módulos de anos distintos em um único escore composto) e ingerir **Administração Direta e Administração Indireta separadamente** em contagens inteiras por vínculo (`estatutários`, `CLT`, `comissionados`, `sem vínculo`), fora dos eixos.

2. **`[P1]` IBGE `MUNIC` — Módulo `Gestão de Riscos e Resposta a Desastres / Defesa Civil` (`COMPDEC`)**
   - **Acesso:** XLSX/CSV aberto IBGE sem chave, granularidade `ibge7`, Zero-PII.
   - **Valor estocológico:** Mede prontidão institucional local de detecção/atuação (`T5` antes do colapso, `95:77-79`) em complemento à exposição física `SGB/CPRM R3/R4` e decretos *ex post* `S2iD`.
   - **Guardrails obrigatórios (`C3`):** Armazenar cada variável binária separadamente (`compdec_exists`, `contingency_plan`, `risk_mapping`, `early_warning`) com **`reference_year` exato** do suplemento; distinguir `"Não possui"` (`0`) de `"Sem informação/Recusa"` (`ApplicableUnknown`); **proibir média percentual de Stevens** (`parte4 §9.1`); e rotular explicitamente como autodeclaração municipal para auditoria de contradição (`FdeState::Both`) frente a `SGB/CPRM` e `S2iD`.

3. **`[P2]` DATASUS / `CNES` Bulk — Rede `SAMU 192` (`tp_unidade = 42` e `76`)**
   - **Acesso:** Já presente no Bulk ZIP FTP aberto do CNES (`tbEstabelecimento`), hoje descartado em `cnes.rs:80-86`, granularidade `ibge7`, Zero-PII.
   - **Valor estocológico:** Proxy físico de infraestrutura de atuação pré-hospitalar móvel (`42`) e centrais de regulação de urgências (`76`) ligado a $\tau_{\mathrm{actuate}}$ (`95:29, 77`).
   - **Guardrails obrigatórios (`C4`):** Deduplicar por `(co_cnes, competencia)` exclusivamente no passe *bulk* (sem misturar com API parcial); e rotular estritamente como **infraestrutura/frota sediada no `ibge7`** (**JAMAIS** `"cobertura municipal 192"` em razão de consórcios intermunicipais; ausência de base sediada = `Inapplicable`), estritamente fora de `s_vital_ppm`.

---

## §4 — Unidade VII.4 (`Cap. 96`: Causalidade Descendente, Grupos Econômicos & Processos Trans-Estratificados)

### Fase 7A — Bugs em Conectores Existentes (100% inéditos, deduplicados)

1. **`[P1 | Blindagem CNPJ Raiz CGU sem Contaminação de timestamp OSC]` `crates/capiba-etl/src/connectors/cgu_sancoes.rs:613-718`**
   - **Achado:** O conector carrega o dump nacional completo `CEIS+CNEP+CEPIM` (sem viés de lote parcial), porém em `persist_cgu_sanctions_as_of_db` (`:675-702`) faz match estritamente por CNPJ 14 dígitos exato (`by_cnpj.get(&cnpj_14)`), invisibilizando sanções ativas na matriz `/0001` quando a prefeitura contrata filial `/0002+` (ao contrário de `compras_pgfn_tcu.rs:1229-1290`). Além disso, na linha `:708` (`WHERE facility_type = 'osc'`), sobrescreve `public_facilities.updated_at = ?2` com o instante da execução do sync CGU.
   - **Correção especificada (com guardrails `C1`–`C3`):**
     - Preservar `cgu_sanctioned` / `cgu_sanctions` estritamente em `cnpj14_exact` (`P1-3B2`);
     - Gravar objeto idempotente separado `cgu_group_root8_exposure` com `"match_scope": "cnpj_root_8"` e lista explícita de ligações/referências (jamais booleano genérico de culpa herdada), limpando/removendo a chave quando expirar na base nacional;
     - Remover `updated_at = ?2` do `UPDATE public_facilities` em `:708`.

2. **`[PODA EXPLÍCITA — NÃO IMPLEMENTAR (`C4`)]` `crates/capiba-etl/src/connectors/compras_pgfn_tcu.rs:1892-1915` (`tcu_group_root8_exposure`)**
   - **Motivo:** A certidão consolidada do TCU é consultada sob demanda exclusivamente para os CNPJs locais já presentes em `contractors`; projetar `tcu_consta` por `cnpj_root_8` apenas no subconjunto local criaria falso negativo estrutural sempre que a matriz `/0001` sancionada não figurar como contratada direta no município. Manter o campo estritamente em `tcu_match_scope = "cnpj_exact"`.

### Fase 7B — Oportunidades de Novos Dados Abertos (`Zero-PII`, `ibge7`, fora dos eixos)

1. **`[P1]` IBGE `MUNIC` — Módulo `Articulação Interinstitucional / Consórcios Públicos Intermunicipais` (Lei 11.107/2005)**
   - **Acesso:** XLSX aberto sem chave, granularidade nativa `ibge7`, Zero-PII (participação municipal em consórcios de saúde, saneamento, resíduos sólidos, educação e meio ambiente).
   - **Valor estocológico:** Mapeia acoplamentos intermunicipais estruturais $A_{ij}$ e contágio compartilhado (`96:29-41, 83`), além de elucidar cobertura regionalizada de serviços como `SAMU 192` e aterros sanitários consorciados.
   - **Guardrails obrigatórios (`C5`):** Manter variáveis binárias separadas por área temática com `reference_year` exato do suplemento (proibida média de Stevens); **PROIBIDO** somar contagens de municípios consorciados para inferir total de consórcios na UF (dupla contagem).

2. **`[P1]` MPT-OIT / INSS — `SmartLab / AEAT` (`CAT` e Auxílios por Incapacidade Acidentária `B91`)**
   - **Acesso:** CSV aberto sem chave (`Observatório de Segurança e Saúde no Trabalho`), agregado por `ibge7`/ano, Zero-PII.
   - **Valor estocológico:** Mede o processo trans-estratificado de desgaste físico e laboral sob pressões produtivas ($S_6 \to S_3/S_4$, `96:99`), estritamente fora de `s_vital_ppm`.
   - **Guardrails obrigatórios (`C6`):** Separar estritamente contagem anual de `CAT` registrada vs **novas concessões anuais** de `B91` (**PROIBIDO** somar `CAT + B91` ou misturar estoques multi-ano); explicitar caveat de cobertura restrita ao **mercado formal e ao município do estabelecimento empregador** ($\ne$ residência, com subnotificação informal); selo diagnóstico lateral.

3. **`[P2]` IBGE `Censo Agropecuário 2017` — SIDRA tabela `6898` (Uso de Agrotóxicos / Orientação Técnica)**
   - **Acesso:** API SIDRA aberta (`N6` `ibge7`), cobertura censitária homogênea nos 5.570 municípios, Zero-PII.
   - **Valor estocológico:** Pressão química/agrária estrutural ($S_6 \to S_1/S_3$, `96:19, 83, 99`) associada a vulnerabilidades de solo e bacia hídrica fora dos eixos oficiais.
   - **Guardrails obrigatórios (`C8`):** Carimbar explicitamente como **atributo estrutural de safra estática `2017`** (**PROIBIDO** calcular série temporal ou tendência contra Censo 2006 por quebra de classificação).

4. **`[PODA EXPLÍCITA — NÃO COLETAR (`C7`)]` ANA `CNARH` (Cadastro Nacional de Usuários de Recursos Hídricos)**
   - **Motivo:** Registra majoritariamente outorgas de rios de domínio da União, sub-representando outorgas estaduais (`DAEE-SP`, `IGAM-MG`, `INEA-RJ`, etc.) e enviesando a comparação por `ibge7`; a cobertura nacional homogênea dos 5.570 municípios já está endereçada por `ANA Atlas Águas` e `ANA Atlas Esgotos` em `handoff-etl-parte6.md §4`.

---

## §5 — Unidade VII.5 (`Cap. 97`: Exceção Auto-Fabricada, Dispensas Emergenciais & Piso de Cuidado)

### Fase 7A — Bugs em Conectores Existentes (100% inéditos, deduplicados)

1. **`[P1 | Whitelist de Reconhecimento Federal no S2iD]` `crates/capiba-etl/src/connectors/ibge_munic_sinisa_s2id.rs:1179-1188, 1285-1289`**
   - **Achado:** O conector já aplica `normalize_pt_ascii` (`:1180`), porém `:1183` aceita qualquer `Status` contendo `"decreto"` sem `"nao reconhec"`, somando decretos municipais indeferidos, arquivados ou ainda em análise em `s2id_desastres_reconhecidos`, e omite a separação de recusas e de `SE` vs `ECP` (`97` Braço 2).
   - **Correção especificada:**
     - Substituir a heurística permissiva por **whitelist estrita** de reconhecimento/homologação federal (`"reconhecid"` / `"portaria"` homologada com exclusão explícita de recusa);
     - Contabilizar apenas recusas explícitas (`"nao reconhec"`, `"indefer"`, `"arquiv"`, `"exclus"`) em `s2id_decretos_nao_reconhecidos`, separando registros `"em analise"` / `"aguardando"` em contagem própria;
     - Extrair **Situação de Emergência (`SE`)** vs **Estado de Calamidade Pública (`ECP`)** exclusivamente da coluna explícita de tipificação de decreto.

2. **`[P2 | Amparo Legal Emergencial & Valor/Inexigibilidade 14.133]` `crates/capiba-etl/src/connectors/pncp.rs:550-615` + `compras_pgfn_tcu.rs:480-510`**
   - **Achado:** `pncp.rs` descarta `amparoLegal`, impedindo distinguir dispensa emergencial (`Lei 14.133 art. 75, VIII`) de dispensa ordinária por valor (`art. 75, I/II`), enquanto `compras_pgfn_tcu.rs:480-495` já consulta `mod_code = 8, 9` mas persiste apenas a contagem `dispensas_qtd`, omitindo valores e inexigibilidades.
   - **Correção especificada:**
     - Extrair `amparoLegal` (`codigo`/`nome`, flag `art_75_viii_emergencial`) para `public_contracts.metadata_json` em `pncp.rs`;
     - Em `compras_pgfn_tcu.rs`, deduplicar `mun_items` por `numero_controle_pncp` antes de agregar e emitir `compras_gov_14133_dispensas_valor_brl`, `compras_gov_14133_inexigibilidades_qtd` e `compras_gov_14133_inexigibilidades_valor_brl` (escopo estrito de nível de compra: **PROIBIDO** somar com totais de `pncp.rs` para evitar dupla contagem).

### Fase 7B — Oportunidades de Novos Dados Abertos (`Zero-PII`, `ibge7`, fora dos eixos)

1. **`[P1]` MDS / SAGI — `BPC` (Benefício de Prestação Continuada: Idosos e PCD)**
   - **Acesso:** CSV / Vis Data aberto sem chave (Dados Abertos MDS/SAGI), `ibge7`, Zero-PII.
   - **Valor estocológico:** Mede o piso público federal de proteção e reprodução social (*"Care expenditure cliffs"*, `97:115-117`) por município, fora de `s_vital_ppm`.
   - **Guardrails obrigatórios:** Separar estritamente `BPC Idoso` vs `BPC PCD`; normalizar `BPC Idoso` pela população `65+` do Censo IBGE 2022 com guarda amostral **`pop_65_plus >= 100`** (mantendo valores crus em municípios menores sem suprimir dado, mas bloqueando taxas per-capita instáveis).

2. **`[P2]` FNDE — `PNAE` (Programa Nacional de Alimentação Escolar: Repasses e `%` Agricultura Familiar)**
   - **Acesso:** Dados Abertos FNDE sem chave, `ibge7`, Zero-PII.
   - **Valor estocológico:** Piso estatutário de reprodução social escolar (`seguranca_alimentar`, meta de `30%` Lei 11.947/2009, `97:115-117`), fora dos eixos oficiais.
   - **Guardrails obrigatórios:** Filtrar estritamente **`Esfera = Municipal`** (evitando dupla contagem com repasses estaduais no mesmo `ibge7`) e mapear `% Agricultura Familiar` não prestado/ausente no SIGPC como **`NULL` (`ApplicableUnknown` Codd)** — nunca como `0`.

3. **`[PODA EXPLÍCITA — NÃO COLETAR]` TSE `Eleições Suplementares Municipais`**
   - **Motivo:** Mistura falecimento e renúncia de prefeitos com cassação judicial/inelegibilidade sem coluna uniforme Zero-PII de causa no corte municipal-anual.

---

## §6 — Unidade VII.6 (`Cap. 98`: Externalização Intermunicipal, Topologia Regional & Demografia de Dependência)

### Fase 7A — Bugs em Conectores Existentes (100% inéditos, deduplicados)

1. **`[P1 | Picos Anuais Aditivos de Queimadas sem Sobrescrita Chuvosa]` `crates/capiba-etl/src/connectors/ipea_inpe.rs:382-449`**
   - **Achado:** `persist_inpe_queimadas_with_period_db` usa `ON CONFLICT(..., reference_year, source_name) DO UPDATE` (`:376`), fazendo meses chuvosos (`2025-12`) sobrescreverem `queimadas_risco_fogo_medio` da estação seca (`2025-08/09`) dentro do mesmo `reference_year`, apagando os picos que alimentam `compute_external_theta`.
   - **Correção especificada (`C1`–`C2`):**
     - **PROIBIDO** renomear `queimadas_risco_fogo_medio` ou `queimadas_risco_fogo_multisat_medio` (lidas por `lakehouse_sync.rs:955`);
     - Adicionar **chaves aditivas** `queimadas_risco_fogo_pico_anual` e `queimadas_risco_fogo_multisat_pico_anual` atualizadas com upsert monotônico `MAX(...)` dentro do mesmo `reference_year`, validando `0.0 <= risco <= 1.0`.

2. **`[P2 | 2ª Chamada SIDRA 9514 (65+) & Razão de Dependência Oficial]` `crates/capiba-etl/src/connectors/ibge.rs:22, 185-235`**
   - **Achado:** A chamada nacional única `N6[all]` da tabela Censo 2022 `9514` limita `classificacao=287[...]` à faixa jovem, omitindo `populacao_65_mais` (indispensável inclusive para normalizar `BPC Idosos` em §5) e `razao_dependencia_demografica_pct`.
   - **Correção especificada (`C3`):**
     - Executar **2ª chamada `N6[all]` separada** na tabela `9514` para as `8` faixas etárias `65+` (`44.560` células < `100.000` teto da API SIDRA), persistindo `populacao_65_mais`;
     - Separar `pop_0_14` de `pop_0_17` nas faixas já baixadas e computar `razao_dependencia_demografica_pct` pela definição demográfica oficial **`(pop_0_14 + pop_65_mais) / pop_15_64 * 100`** (com guarda `pop_15_64 > 0`).

### Fase 7B — Oportunidades de Novos Dados Abertos (`Zero-PII`, `ibge7`, fora dos eixos)

1. **`[P1 — PAREAMENTO OBRIGATÓRIO]` DATASUS `SIH/SUS` Matriz Intermunicipal Origem × Destino (`MUNIC_RES` × `MUNIC_MOV`) + IBGE `REGIC 2018` (Saúde Média/Alta Complexidade & Arranjos Populacionais)**
   - **Acesso:** FTP aberto OpenDataSUS (`RD*.dbc`/CSV sem chave) + CSV/XLSX aberto IBGE `REGIC 2018` sem chave, granularidade nativa `ibge7`, Zero-PII (estritamente distinto da taxa local de ocupação de leitos listada em `parte4:22`).
   - **Valor estocológico:** Mede fluxos bilaterais reais de internação (`MUNIC_RES != MUNIC_MOV`, `98:101-107`) ancorados à topologia hierárquica oficial de polos regionais (`REGIC 2018`, `98:87, 129`).
   - **Guardrails obrigatórios (`C4`–`C5`):**
     - **Pareamento obrigatório:** separar evasão de **Atenção Primária / `ICSAP`** de internações de **Média/Alta Complexidade pactuadas em polos `REGIC`** — proibindo classificar polos virtuosos do SUS (ex.: Barretos, Sobral) como "predadores" pela alta fração de AIHs de não-residentes;
     - Carimbar `REGIC` como **safra estática `2018`** e `SIH/SUS` com `as_of_competencia` explícito + **`is_provisional = 1`** nas últimas 2 competências; estritamente fora de `s_vital_ppm`.

2. **`[PODA EXPLÍCITA — NÃO COLETAR (`C6`)]` IBGE Censo 2022 `% Responsável Feminino`**
   - **Motivo:** Convenção autodeclarada de chefia domiciliar (~50% nacional, mais elevada em centros urbanos de maior renda e anti-correlacionada com déficit público de cuidado).

---

## §7 — Unidade VII.7 (`Cap. 99` + Conclusão: Proxies Estruturais $R_1$-Compatíveis de Desgaste & Fechamento da Parte VII)

### Fase 7A — Bugs / Lacunas em Conectores Existentes (100% inéditos, deduplicados)

1. **`[P2 | Anti-Sentinela & Sobrecarga Horária Multivínculo R_1-Compatível no CNES]` `crates/capiba-etl/src/connectors/cnes.rs:924, 1376-1441, 1672-1692`**
   - **Achado:** `ingest_cnes_bulk_zip_db` já processa 1 ZIP de 1 competência (sem somar meses distintos), porém `tbCargaHorariaSus` (`:1419-1438`) omite `qt_carga_horaria_outros` e não filtra valores sentinela em `co_profissional_sus` / `co_equipe` (`""`, `"0"`, `"000000"`, `"NA"` colidiriam todos no mesmo hash).
   - **Correção especificada:**
     - Rejeitar strings vazias e sentinelas (`"0"`, `"000000"`, `"NA"`) antes de calcular hash efêmero em memória (`sha256` truncado a 128 bits, **descartado** ao fim do passe bulk — Zero-PII);
     - Emitir chaves aditivas `cnes_carga_horaria_outros_h` e `cnes_carga_horaria_sus_total_h` (`amb + hosp + outros`);
     - Emitir `cnes_horas_sus_por_profissional_local` estritamente quando `profissionais_distintos_validos >= 10`, rotulado explicitamente pelo município-sede do estabelecimento SUS e isolado fora de `s_vital_ppm`.

### Fase 7B — Oportunidades Finais de Novos Dados Abertos (`Zero-PII`, `ibge7`, fora dos eixos)

1. **`[P1/P2]` INEP / MEC — `Indicadores Educacionais Municipais` (`IRD`, `AFD`, `ATU`, `ICG`)** *(distintos de `IED` em `parte6:125` e `TDI` em `parte5:150`)*
   - **Acesso:** Planilhas oficiais abertas do INEP (`download.inep.gov.br`), **exclusivamente na versão agregada por Município (`ibge7`)** (**PROIBIDO** ingerir a planilha desagregada por escola para eliminar qualquer risco de reidentificação de professores).
   - **Valor estocológico:**
     - `IRD` (`Regularidade do Corpo Docente`) & `AFD` (`Adequação da Formação Docente`): proxies estruturais $R_1$-compatíveis de rotatividade/atrito de equipe em janela de 5 anos e adequação técnica (`99:99`);
     - `ATU` (`Média de Alunos por Turma`) & `ICG` (`Complexidade de Gestão Escolar`): carga de atendimento e complexidade organizacional em sala/escola (`99:99`).
   - **Guardrails obrigatórios (anti-Simpson & Ordinal):**
     - Filtrar estritamente `Dependência = Municipal` no `ibge7`;
     - Em `ATU`, **fatiar obrigatoriamente por etapa de ensino** (`atu_creche`, `atu_pre_escola`, `atu_ef_anos_iniciais`, `atu_ef_anos_finais`), evitando Paradoxo de Simpson ao promediar etapas heterogêneas;
     - Tratar `AFD` (`Grupos 1..5`) e `ICG` (`Níveis 1..6`) como composições sob `ScaleKind::Ordinal` (ingerir apenas proporções `%` por estrato — **PROIBIDO** calcular média de códigos numéricos), estritamente fora de `s_epi_ppm`.

2. **`[PODA EXPLÍCITA — NÃO COLETAR]` Microdados nominais `RAIS`/`CAGED`/`SIAPE` CID-burnout e `SINAN` Transtornos Mentais do Trabalho**
   - **Motivo:** Microdados de afastamento individual conflitam com `Zero-PII` / Recusa Ética $R_1$, enquanto notificações `SINAN` de saúde mental no trabalho sofrem subnotificação extrema fora dos municípios com `CEREST` ativo.
