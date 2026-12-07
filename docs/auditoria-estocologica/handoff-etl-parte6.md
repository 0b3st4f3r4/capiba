# Handoff ETL — Parte VI (`The Trajectory of Aim`: Cap. `86`–`92`)

**Destinatário:** Segundo Swarm de ETL / Enriquecimento do Lakehouse (`capiba-etl`).  
**Origem:** Auditoria Estocológica Tri-Familiar (`stochology` Parte VI × `capiba`), estritamente **READ-ONLY** sobre conectores (deduplicado contra `handoff-etl-parte2.md`, `parte3.md`, `parte4.md` e `parte5.md`).

> [!IMPORTANT]
> **Invariantes transversais obrigatórios (Zero-PII & Codd 4-estados):**
> 1. Nenhuma nova coluna/métrica de `Fase 6B` altera `s_gov_ppm`, `s_epi_ppm` ou `s_vital_ppm` sem decisão explícita (selos diagnósticos laterais ficam fora dos índices compostos para blindar contra Goodhart).
> 2. Ausência em API/XLSX ≠ zero medido: respeitar `MeasuredZero` vs. `EntityOmissionVerified` vs. `ApplicableUnknown` / `Inapplicable`.
> 3. **ZERO PII** (sem CPF, nome civil em texto livre, telefone, e-mail ou endereço residencial de pessoas físicas).

---

## §1. Cap. `86` — Guard `T1` (*Posture Before the Bowstring Draws*, $P_3 \to P_2$) (`DEC-133`)

### Fase 6A — Bugs de Framing e Viés de Porta ($b_{\mathrm{door}}$) em Conectores Existentes

1. **`[P1/ETL-BUG | T1 Door Bias]` `crates/capiba-etl/src/connectors/pncp.rs:286-382` (`classify_policy_domain`):**
   - **Problema:** `norm.contains(...)` sem fronteira de palavra classifica contratos administrativos rotineiros em domínios **VITAIS** (corrompendo tanto a matriz de capital quanto `policy_domain_code` em `detect_contract_splitting` de `diagnostics.rs:245`):
     - `"ubs"` (`:313`) casa `"substituicao"`, `"subestacao"`, `"subsidio"`, `"subsolo"` -> `"saude"`;
     - `"upa"` (`:314`) casa `"ocupacao"`, `"desocupacao"`, `"roupas"` -> `"saude"`;
     - `"sus"` (`:320`) casa `"sustentavel"`, `"sustentabilidade"`, `"suspensao"` -> `"saude"`;
     - `"suas"` (`:327`) casa `"suas necessidades"` / `"suas instalacoes"` -> `"assistencia_social"`;
     - `"obra"` (`:350`) casa `"cobranca"`, `"dobradica"`, `"manobra"` e inclusive `"mao de obra"` (terceirização administrativa genérica) -> `"infraestrutura_saneamento_habitacao"`;
     - `"guarda"` (`:364`) casa `"guarda de documentos"` / `"salvaguarda"` -> segurança;
     - Concatenar `format!("{u} {object_summary}")` (`:288`) com `if/else if` joga `"Hospital da Criança"` para `"infancia_juventude"` antes de `"saude"`.
   - **Ação esperada:** substituir `.contains()` em siglas e termos curtos por correspondência por **token/fronteira de palavra** (`split(|c: char| !c.is_ascii_alphanumeric())`), neutralizar `"mao de obra"` antes do token `"obra"`/`"obras"`, restringir `"guarda"` a `"guarda municipal"`/`"guarda civil"`/`"gcm"`, avaliar `object_summary` prioritariamente antes de recorrer ao `unit_name`, e cobrir todas essas colisões em testes unitários de regressão.

2. **`[P1/ETL-BUG | T1 Door Bias]` `crates/capiba-etl/src/connectors/eixo_f_ouvidorias.rs:237-275` (`stream_parse_falabr_csv_with_adherence`):**
   - **Problema:** quando `esfera == "Municipal"` mas `municipio_do_orgao` vem vazio ou `"Não informado"`, o parser faz fallback silencioso para `municipio_manifestacao` (município de residência do cidadão manifestante, não do órgão competente) e em `:274-275` ainda insere esse território em **`adherent_muns`**, transformando falsamente municípios sem ouvidoria municipal aderente (`Inapplicable`) em aderentes e contaminando a taxa de resolução do órgão.
   - **Ação esperada:** remover o fallback silencioso para `municipio_manifestacao` na atribuição do órgão competente e contabilizar essas linhas explicitamente em `unattributed_municipal_rows` no relatório de proveniência (`territory_data_provenance`).

### Fase 6B — Oportunidades de Dados Abertos Zero-PII (`T1` *Pre-Draw Framing*)

| Prioridade | Fonte & Acesso | Objeto Estocológico (`Cap. 86`) | Restrições Zero-PII / Anti-Goodhart |
| :--- | :--- | :--- | :--- |
| **`[P1]`** | **PNCP — `PCA` (Plano de Contratações Anual)** (`https://pncp.gov.br/api/consulta/v1/pca`, público, sem chave) | Fita de controle pré-disparo ($\mathbf{u}_t$) da Lei 14.133/2021 para cruzar planejamento pré-exercício vs. contratos efetivos/emergenciais em `pncp.rs` (ancoragem externa anti-reframed *post hoc*) | Zero-PII; ausência do PCA no PNCP = `EntityOmissionVerified` ou `ApplicableUnknown` (nunca `MeasuredZero`); selo diagnóstico fora dos eixos compostos |
| **`[P1]`** | **SICONFI — `RREO Anexo 02` / `DCA I-E` por Subfunção** (`301` Atenção Básica vs. `302` Hospitalar; `365` Infantil vs. `361` Fundamental; `511` Saneamento Rural vs. `512` Urbano — API já conectada em `siconfi.rs:101-145`) | Evidencia escolhas de enquadramento pré-gasto e assimetria territorial dentro da mesma função orçamentária LOA sem novo provedor | Zero-PII; usa payload já consultado sem chave; estritamente selo lateral diagnóstico fora de `s_gov_ppm` |
| **`[P2]`** | **IBGE `MUNIC` — Caráter Deliberativo/Paritário e Reunião Efetiva (12m) dos Conselhos** (mesmo XLSX aberto já ingerido em `ibge_munic_sinisa_s2id.rs:560-619`) | Complementa a existência binária `munic_conselho_*` já ingerida, filtrando conselhos formalistas sem reunião nem paridade ($\mathrm{Cov}(\alpha_j, \alpha_{j'})$ / diversidade de porta `T1`) | Zero-PII; sem novo provedor; manter fora de `s_gov_ppm` para não incentivar formalismo burocrático |

---

## §2. Cap. `87` — Guard `T2` (*Aiming Against Counterfactual Winds*, $P_2 \to P_1$) (`DEC-137`)

### Fase 6A — Bugs de Agnotologia e Certeza Estagnada em Conector Existente

- **`[P1/ETL-BUG | T2 Agnotology & Stale Certainty]` `crates/capiba-etl/src/connectors/cgu_sancoes.rs:487-502, 674-718, 754-806`:**
  1. `read_first_csv_from_zip` (`:487-502`) lê cegamente `archive.by_index(0)` sem validar extensão `.csv` nem iterar múltiplos CSVs dentro do ZIP (se houver manifesto/README na posição `0` ou dump particionado, registros são perdidos silenciosamente).
  2. Em carga completa online, se algum cadastro nacional (`CEIS`, `CNEP` ou `CEPIM`) retornar `0` linhas por quebra de schema/download/HTML, `persist_cgu_sanctions_as_of_db` (`:754-806`) grava `"ingested"` e **`"measured_zero"`** (`contratadas_sancionadas_cgu_count = 0`) em todos os municípios em `active_contract_terrs`. **Atenção crítica de compatibilidade:** o teste unitário `cgu_sancoes.rs:1093-1102` invoca `persist_cgu_sanctions_as_of_db` com apenas 4 linhas de `CEIS` (`cnep == 0, cepim == 0`); portanto, a trava `ceis > 0 && cnep > 0 && cepim > 0 -> source_unavailable` (nunca `measured_zero`) deve ser aplicada no entrypoint online **`sync_cgu_sancoes`**, preservando a fixture unitária!
  3. O loop de marcação (`:674-718`) atualiza `contractors.metadata_json` e `public_facilities.metadata_json` apenas para CNPJs presentes em `by_cnpj`: entidades antes marcadas com `cgu_sanctioned: true` / `has_active_sanction: true` nunca têm a flag limpa após anulação ou expiração em dump completo válido. Reconciliar e limpar o status obsoleto nessas cargas completas (preservando `cgu_checked_at`).

### Fase 6B — Oportunidades Inéditas de Dados Abertos Zero-PII (`T2`)

| Prioridade | Fonte & Acesso | Objeto Estocológico (`Cap. 87`) | Restrições Zero-PII / Codd / Anti-Goodhart |
| :--- | :--- | :--- | :--- |
| **`[P1]`** | **Ministério da Saúde — `SISAGUA` (Água para Consumo Humano: Agrotóxicos, Coliformes & Cloro Residual)** (`dados.gov.br` / OpenDataSUS CSV aberto, sem chave, `ibge7`) | Espelho brasileiro de `Cap. 87 §6.2.1` (*Schäffer et al. 2023*): distingue amostras acima do VMP vs. ausência de laudos/monitoramento obrigatório *(distinto de `ANA Qualiágua` de rio bruto)* | Zero-PII; `0` laudos de agrotóxicos = `missing_test_coverage` / `ApplicableUnknown` (jamais `"água segura"`); selo lateral fora dos eixos compostos |
| **`[P1]`** | **IBAMA — Autos de Infração Ambiental & Áreas Embargadas** (`dadosabertos.ibama.gov.br`, CSV/JSON sem chave, `ibge7` + PJ `cnpj_root_8`) | Contrafactual regulatório federal independente (`T2`) cruzando embargos ativos PJ com `contractors` PNCP e totais municipais por `(ibge7, ano, status)` | **Estritamente Zero-PII:** descartar integralmente registros PF/CPF na entrada (`cgu_sancoes.rs:207`); selo lateral fora dos eixos compostos |
| **`[P2]`** | **DATASUS / OpenDataSUS — `SIM` Mortalidade Materna & Causas Evitáveis (`0–4` anos, Lista Brasileira)** (CSV/DBC sem chave, `ibge7`) | Contrafactual vital de evitabilidade (`T2`), distinto da mortalidade infantil geral (`outcomes.rs`) e de causas mal definidas `R00–R99` (`parte5 §5.2`) | Zero-PII; usar estritamente **`CODMUNRES`** (nunca `CODMUNOCOR`) + guarda obrigatória `small_live_births_lt_100` (`reputation.rs:498`) / agregação plurianual; selo lateral fora dos eixos |

---

## §3. Cap. `88` — Guard `T3` (*What the Wind Leaves on Stone*, $P_1 \to P_2$) (`DEC-140`)

### Fase 6A — Bug de Saturação MNAR & Quantil Degenerado em Conector Existente

- **`[P1/ETL-BUG | T3 MNAR Tail Saturation & Degenerate P99]` `crates/capiba-etl/src/connectors/contract_links.rs:496-613` (`compute_contract_tail_quantiles_tx`):**
  1. `:502-511` consulta `is_truncated = 1` apenas em `source_code = 'pncp_contracts'`, ignorando fontes `tce_*` truncadas no mesmo município/ano, e continua gravando `contracts_value_p90_brl`, `contracts_value_p99_brl` e `contracts_max_share_pct` apenas marcando `is_provisional = 1` (`:554`) — violando o Teorema de Saturação MNAR (`y_max = +∞ => q_U(p) = +∞` sob qualquer truncamento).
  2. Para `n < 100` (a guarda atual é `MIN_CONTRACTS_FOR_CONCENTRATION = 5`), `p99_idx` degenera em `n - 1` (`P99 == max` em `n = 5..99` e `P99 == P90 == max` em `n = 5..10`).
  - **Ação esperada:**
    - Verificar `is_truncated = 1` em `pncp_contracts` **e** em fontes `tce_*` do município/ano.
    - Suprimir `contracts_value_p90_brl` (sob truncamento ou `n < 10`), `contracts_value_p99_brl` (sob truncamento ou `n < 100`) e `contracts_max_share_pct` (sob truncamento ou `n < 5`), preservando `contracts_value_median_brl` marcada com `is_provisional = 1` quando aplicável.
    - **Limpeza residual obrigatória:** executar `DELETE FROM territory_indicators` das chaves de cauda suprimidas naquele `(mun_tid, ref_year)` para nunca reter valores obsoletos de execuções anteriores.
    - **Guarda de teste sincronizada:** atualizar o teste unitário `contract_links.rs:768-832` (atualmente semeia `"br-pe-olinda"` com `is_truncated = 1` e `n = 5` e asserta `tail_quantile_indicators_upserted == 9` e `Some((100_000_000, 1))` para `p90_brl`/`p99_brl`).

### Fase 6B — Oportunidades Inéditas de Dados Abertos Zero-PII (`T3`)

| Prioridade | Fonte & Acesso | Objeto Estocológico (`Cap. 88`) | Restrições Zero-PII / Codd / Anti-Goodhart |
| :--- | :--- | :--- | :--- |
| **`[P1]`** | **Ministério da Saúde — `SISVAN` (Estado Nutricional Infantil `0–5` anos + Taxa de Cobertura de Acompanhamento $f$)** (Relatórios Públicos / OpenDataSUS aberto, sem chave, `ibge7`) | Espelho cívico direto da identidade de Meng / cobertura $f$ (`88:78`): cruza desfecho nutricional infantil com a fração acompanhada $f$, impedindo interpretar baixa triagem como ausência de desnutrição | Zero-PII (agregado municipal); cobertura mínima/ausente -> `low_coverage_selection_warning` / `ApplicableUnknown` (nunca `0%`); selo lateral fora dos eixos compostos |
| **`[P1]`** | **Ministério da Saúde — `SIOPS` (% Receita Própria em Saúde `LC 141/2012`, Gasto Próprio per Capita & Situação de Transmissão/Homologação)** (Dados abertos MS sem chave, `ibge7`, safra bimestral/anual) | Auditoria bitemporal `T3` dupla camada: distingue inadimplência de transmissão (`EntityOmissionVerified` federal independente) de subexecução do piso constitucional de `15%` | Zero-PII; registrar status de transmissão/homologação + janela bitemporal (`bimestre/ano` × `data_homologacao`); selo lateral fora dos eixos compostos |
| **`[P2]`** | **FNDE / MEC — `SIOPE` (% MDE Constitucional `25%`, % FUNDEB Magistério `70%` & Situação de Transmissão Municipal)** (Dados Abertos FNDE sem chave, `ibge7`; distinto de `siconfi.rs:47`) | Contraparte educacional do `SIOPS`: separa omissão de prestação de contas no FNDE (`EntityOmissionVerified`) de subexecução homologada de MDE/Magistério | Zero-PII; preservar status Codd (`homologado` vs. `pendente/inadimplente`); selo lateral fora dos eixos compostos |

---

## §4. Cap. `89` — Guard `T4` (*Curvature of the Flight Path*, $P_2 \to P_3$) (`DEC-143`)

### Fase 6A — Bugs de Truncamento ($X \wedge K$), Falha Parcial Silenciosa & Soma `f64` em Conector Existente

- **`[P1/ETL-BUG | T4 Tail Truncation & Silent Partial-Modality MeasuredZero]` `crates/capiba-etl/src/connectors/compras_pgfn_tcu.rs:54-56, 256-263, 319-334, 409-535` (`sync_compras_gov_14133_db`):**
  1. **Falha HTTP/parse parcial de modalidade vira `is_truncated = false` / `"measured_zero"` (`:433-475, 521-534`):** se `mod_code = 6` (Pregão Eletrônico) falhar na página `1` (`break` em `:443, 446, 449`), `reported_total` não incrementa e `truncated` segue `false`; se outra modalidade retornar HTTP `200` com `0` registros, `any_http_ok` vira `true` e grava `is_truncated = false` + `"measured_zero"`.
  2. **Teto de paginação (`COMPRAS_GOV_PAGE_SIZE = 50`, `COMPRAS_GOV_MAX_PAGES = 20` $\implies 1.000$ itens/modalidade) com `is_provisional = 0` + soma `f64` + `unwrap_or(i64::MAX)` (`:256-262, 409-410, 484-512, 530-532`):** `:409-410, 505, 532` gravam `is_provisional = 0` para qualquer ano encerrado (`year < current_year`) **mesmo quando `truncated == true`** ($X \wedge K$ silencioso como total definitivo), somam em `f64` (`sum_est`/`sum_hom`) desperdiçando `valor_homologado_cents` inteiro, e `:262` faz `unwrap_or(i64::MAX)` silencioso.
  3. **`infer_domain_brief` sem fronteira de palavra (`:319-334`):** `.contains("obra")`, `.contains("suas")` e `.contains("veicul")` repetem colisões idênticas às do `pncp.rs` (§1).
  - **Ação esperada (`0` conflitos com testes existentes `:2673-2853`):**
    - Rastrear `modalities_failed > 0`: qualquer falha de modalidade força `truncated = true` (e `total_qtd == 0 && modalities_failed > 0` grava `"source_unavailable"`, nunca `"measured_zero"`).
    - Em `:505`, gravar `is_provisional = is_prov || truncated || reported_total > total_qtd` (ou suprimir totais anuais agregados amputados quando `truncated`), acumular em `i128` centavos via `checked_cents_to_x10000`, e trocar `:262` por `i64::try_from(c).ok()`.
    - Unificar `infer_domain_brief` (`:319-334`) com o classificador por token/fronteira de palavra do `pncp.rs` (§1).

### Fase 6B — Oportunidades Inéditas de Dados Abertos Zero-PII (`T4`)

| Prioridade | Fonte & Acesso | Objeto Estocológico (`Cap. 89`) | Restrições Zero-PII / Codd / Anti-Goodhart |
| :--- | :--- | :--- | :--- |
| **`[P1]`** | **ANA / SNIRH — `Atlas Esgotos: Despoluição de Bacias Hidrográficas`** (Dados Abertos ANA/SNIRH CSV/GeoJSON sem chave, `ibge7`: carga orgânica gerada vs. remanescente lançada `kg DBO/dia` + corpo receptor) | Espelho físico exato de $(X - K)_+ \to \Theta_{\mathrm{basin}}$ (`89:113`): mede a externalização real despejada a jusante pelo município *(distinto de `ANA Qualiágua` IQA e `SINISA`)* | Zero-PII; preservar safra/cenário do Atlas; selo lateral de $\Theta_{\mathrm{basin}}$ fora de `s_epi`/`s_vital`/`s_gov` |
| **`[P1]`** | **SGB / CPRM — Setorização de Áreas de Alto e Muito Alto Risco Geológico (`R3`/`R4`: deslizamento, inundação, enxurrada)** (GeoSGB Dados Abertos sem chave, agregado `ibge7`: setores, moradias e população exposta) | Espelho de `Cap. 89 Prop. 2` (*"smallest physical exposure to ruin"*, `89:99`): estoque estrutural exposto antes do desastre *(distinto de `S2iD` e `CEMADEN`)* | Zero-PII (agregado municipal); município não setorizado pelo SGB = `ApplicableUnknown` (nunca `0`); selo lateral fora dos eixos compostos |
| **`[P2]`** | **ANA — `Atlas Águas` (Segurança Hídrica do Abastecimento Urbano nos `5.570` municípios)** (Dados Abertos ANA sem chave, `ibge7`: balanço oferta/demanda de manancial e vulnerabilidade hídrica da sede) | Margem física não-substitutível de $S_{\mathrm{vital}}$ (`Cap. 89`) indicando déficit estrutural de manancial antes da ruptura *(distinto de `Hidroweb`, `Qualiágua` e `SNISB`)* | Zero-PII; índice qualitativo tratado estritamente como `ScaleKind::Ordinal` (`89:63`, sem média aritmética); selo lateral fora dos eixos compostos |

---

## §5. Cap. `90` — Guard `T5` (*The Crosswind Clock and Vessel*, $P_1 \to P_3$) (`DEC-146`)

### Fase 6A — Bug de Parser SICONFI RGF (`º` `U+00BA` Descartado -> `rgf_dcl_rcl_pct` Apagado)

- **`[P1/ETL-BUG | T5 Fiscal Ruin Solvency Parser Failure]` `crates/capiba-etl/src/connectors/siconfi.rs:589-864, 2837-2850` & `crates/capiba-core/src/cpf.rs:123-140`:**
  1. `cpf::normalize_pt_ascii` (`cpf.rs:139`) descarta `'º'` (`U+00BA`) e `'ª'` (`U+00AA`) (`_ => None`), convertendo os cabeçalhos reais da STN `"Até o 3º Quadrimestre"` / `"Até o 2º Semestre"` em `"ate o 3 quadrimestre"` / `"ate o 2 semestre"`. Assim, `siconfi.rs:818-819` e `:825-826` (`format!("{periodo}o quadrimestre")` / `"{periodo}o semestre"`) **nunca casam** na API SICONFI real, apagando silenciosamente `dcl_val` / `rcl_divida_adj` (`rgf_dcl_rcl_pct`) quando ausente a linha simplificada!
  2. `:806` (`DespesaComPessoalTotal`) aceita qualquer coluna contendo `"quadrimestre"`/`"semestre"` sem validar `periodo`.
  3. Todos os três parsers (`:626` RREO-02, `:721` RREO-01 e `:799` RGF) usam `Value::as_f64` rígido (rejeitando `valor` stringificado); e `:852-855` deve revisar `is_provisional` para competências correntes ainda abertas.
  - **Ação esperada:**
    - Criar helper local `normalize_siconfi_header(s: &str)` em `siconfi.rs` mapeando `'º' | '°' -> 'o'` e `'ª' -> 'a'` antes de chamar `normalize_pt_ascii` (**sem** alterar a assinatura/comportamento público de `cpf::normalize_pt_ascii`), aceitando tanto `"{periodo}o ..."` quanto `"{periodo} ..."`.
    - Filtrar `periodo` também em `DespesaComPessoalTotal` (`:806`), aceitar string numérica em `:626, 721, 799`, e adicionar teste unitário com cabeçalho real `"Até o 3º Quadrimestre"` (`U+00BA`) em `siconfi.rs:2843`.

### Fase 6B — Oportunidades Inéditas de Dados Abertos Zero-PII (`T5`)

| Prioridade | Fonte & Acesso | Objeto Estocológico (`Cap. 90`) | Restrições Zero-PII / Codd / Anti-Goodhart |
| :--- | :--- | :--- | :--- |
| **`[P1]`** | **ANATEL — Registro de Interrupções de Serviços de Telecomunicações** (Dados Abertos ANATEL / `dados.gov.br` CSV sem chave, `ibge7`: eventos, usuários afetados e `TTR` em horas) | Choque de modo comum ($c_{\mathrm{imp}}$, `90:137`) e `TTR_eff` de blackout de conectividade DTN/cívica *(distinto de acessos em `anatel.rs` e `ANEEL DEC/FEC`)* | Zero-PII; usar mediana/`p90` de duração; `MeasuredZero` apenas sob cobertura auditada da competência/operadora; selo lateral fora dos eixos |
| **`[P1]`** | **INEP / MEC — Indicador de Esforço Docente (`IED`)** (Dados Abertos INEP XLSX/CSV sem chave, `ibge7`: `%` de docentes nas faixas `5+6` — `> 300` alunos / `3` turnos / `>= 3` escolas) | Desgaste alostático e reserva humana de linha de frente (`Cap. 90 §2.3`) *(distinto de `inep.rs` e `IDEB`)* | Zero-PII; **faixas `1..6` são `ScaleKind::Ordinal`** — ingerir estritamente `%` nas faixas críticas `5+6` (jamais média das faixas); selo lateral fora dos eixos |
| **`[P2]`** | **DATASUS / OpenDataSUS — `SIVEP-Gripe` (`SRAG`)** (CSV aberto sem chave, `CO_MUN_RES` `ibge7`: UTI, ventilação invasiva e mediana/`p90` de `DT_SIN_PRI -> DT_INTERNA`) | Saturação de fila vital (`Kingman` $\rho_{\mathrm{queue}} \to 1^-$) e latência hospitalar `TTR_eff` (`90 §2.2/§3`) *(distinto de `SINAN` arboviroses e `SIH/SUS`)* | Zero-PII; estritamente **`CO_MUN_RES`** (nunca `CO_MUN_NOT`); tripla bitemporalidade `DT_SIN_PRI <= DT_DIGITA <= t_cut` com `is_provisional = true` nas últimas 8 semanas + guarda MNAR em `p90`; selo lateral fora dos eixos |

---

## §6. Cap. `91` — Guard `T6` (*When the Target Reads the Archer*, $P_3 \to P_1$) (`DEC-149`)

### Fase 6A — Bug de Captura-Recaptura Parcial, Saldo Negativo & Upsert `is_provisional` no TCE-SP

- **`[P1/ETL-BUG | T6 Corrupted Capture-Recapture Benchmark]` `crates/capiba-etl/src/connectors/tce_captura.rs:218-255, 589-683` (`parse_tce_sp_despesas` + `sync_tce_sp_db` + `INDICATOR_UPSERT_SQL`):**
  1. `sync_tce_sp_db` (`:596-662`) não contabiliza meses falhos (`months_succeeded`/`months_failed`): com até `11` meses em falha HTTP e `1` mês `200`, `any_http_ok = true` grava soma amputada com `is_truncated: false` (`:658`), `is_provisional: false` (`:660`) ou `"measured_zero"` se o único mês ok vier vazio.
  2. `INDICATOR_UPSERT_SQL` (`:247-255`) **hardcoda `0` para `is_provisional` em `VALUES` (`:250`) E omite `is_provisional = EXCLUDED.is_provisional` no `ON CONFLICT DO UPDATE` (`:251-255`)** — impedindo marcar provisoriedade até em anos correntes/truncados.
  3. `parse_tce_sp_despesas` (`:218-245`) aplica `net_brl.max(0.0)` por mês isolado (apagando anulações intermensais de empenho), retorna silenciosamente `(0, 0.0)` em JSON inválido e testa igualdade exata `"reforco"`/`"anulacao"` (ignorando `"reforco de empenho"` / `"anulacao de empenho"`).
  - **Ação esperada (`S5` incorporado; atualizar assinatura no teste `:2016-2018`):**
    - Alterar `parse_tce_sp_despesas` para retornar `Result<(usize, i128), String>` em **centavos `i128` com sinal**, casando `"empenhado"`, `"reforco"`/`"reforco de empenho"` e `"anulacao"`/`"anulacao de empenho"`, e falhando explicitamente em JSON inválido.
    - Somar os 12 meses com sinal: se a soma anual em `i128` for `< 0`, **NÃO coagir silenciosamente a `0` (`R$ 0,00`)** — suprimir `tce_sp_despesas_valor_brl` registrando anomalia `negative_annual_net` em `detail` com `is_provisional = true`.
    - Rastrear `months_failed > 0` $\implies$ `is_truncated = true` e `is_provisional = true` (`"source_unavailable"` quando `total_cnt == 0`, jamais `"measured_zero"`), parametrizando `is_provisional = (year >= current_year) || (months_failed > 0)` em `VALUES` e no `DO UPDATE` de `INDICATOR_UPSERT_SQL` (`:250-255`).

### Fase 6B — Oportunidades Inéditas de Dados Abertos Zero-PII (`T6`, Contratos Refinados por `S4`)

| Prioridade | Fonte & Acesso | Objeto Estocológico (`Cap. 91`) | Restrições Zero-PII / Codd / Anti-Goodhart |
| :--- | :--- | :--- | :--- |
| **`[P1]`** | **CGU — Programa de Fiscalização em Entes Federativos (`FEF` & Histórico de Sorteios Públicos)** (`dadosabertos.cgu.gov.br` / `e-Aud` sem chave, `ibge7`) | Contraparte federal de `Cap. 91 Remedy 2` (`91:133`, *sealed randomized probe draws*): distingue auditoria por sorteio aleatório de ciclo por matriz/censo | Zero-PII (descartar nomes/CPFs); gravar **`selection_method`** (`"random_draw" \| "risk_matrix" \| "census"`); não fiscalizado no ciclo = `Inapplicable`/`NotSampled` (jamais `MeasuredZero`); selo lateral fora dos eixos |
| **`[P2]`** | **IRB / Tribunais de Contas — `IEGM` (`i-Educ..i-GovTI`)** (Dados Abertos TCEs/IRB CSV/JSON sem chave, `ibge7`; cobertura CSV variada entre UFs) | Selo complementar de aderência de planejamento/TI auditada pelos TCEs *(vedado como benchmark físico não-performativo `T3` por conter questionários municipais)* | Zero-PII; **faixas `A / B+ / B / C+ / C` são `ScaleKind::Ordinal`** (jamais média aritmética); sem validação = `ApplicableUnknown`; selo lateral fora dos eixos |
| **`[P2]`** | **CGU — `Escala Brasil Transparente (EBT 360°)`** (CGU / `dados.gov.br` CSV/XLSX aberto com código IBGE, `ibge7`; safra estática fechada) | Auditoria federal independente de transparência ativa e pedidos LAI simulados *(distinto de `PNTP` e `Fala.BR`)* | Zero-PII; recorte amostral restrito aos `665` municípios **`> 50k` hab. (+ capitais)** — `<= 50k` hab. = `Inapplicable` de frame populacional, elegível não avaliado = `ApplicableUnknown`; selo lateral fora dos eixos |

---

## §7. Cap. `92` + Conclusão — Guard `T7` (*The Sealed Bow and the Uncommuted Verdict*) (`DEC-152`)

### Fase 6A — Enriquecimento TSE Corrompe Relógio Bitemporal S3* (+ Backfill `S3` & `checked_*` Parcial `S4`)

- **`[P1/ETL-BUG | T7 Post-Hoc Enrichment Poisons S3* Lookahead Clock]` `crates/capiba-etl/src/connectors/tse.rs:2827-2960` (`persist_tse_accounts_db` × `lakehouse_sync.rs:2574, 2642`):**
  1. **Sobrescrita de `public_contracts.updated_at = now` (`:2838-2841`):** ao anexar `"tse_contractor_campaign_match": true` em `metadata_json`, executa `UPDATE public_contracts SET metadata_json = ?1, updated_at = ?2 WHERE id = ?3`, disparando o filtro anti-*lookahead* `pc_updated_at > audit_created_at` em `lakehouse_sync.rs:2642` e **evictando silenciosamente TODAS as vistorias S3* anteriores daqueles contratos do cálculo de Murphy Brier**!
  2. **Aritmética `f64`, proveniência nacional & `is_provisional` fixo (`:2851-2937`):** `:2867, 2883, 2899, 2919` usam `scale_metric_x10000` em `f64`; `:2932` grava `source_total_records = acc.rows_read` (total nacional!) em cada município; e `:2851` fixa `is_provisional = 0` mesmo em ciclo eleitoral em curso.
  - **Ação esperada (`S3` + `S4` integrados):**
    - Remover `updated_at = ?2` do `UPDATE public_contracts` (`:2838-2841`), registrando `"tse_enriched_at": now` dentro de `metadata_json`.
    - **Reparo/backfill idempotente de bases já contaminadas (`S3`):** nos registros em `public_contracts` com `"tse_contractor_campaign_match": true` cujo `updated_at >= tse_checked_at` e `start_date` válido, restaurar `public_contracts.updated_at = start_date || 'T00:00:00Z'` e recomputar `lookahead_excluded_n` no próximo `sync_lakehouse`.
    - Substituir `scale_metric_x10000` por `checked_cents_to_x10000` / `checked_scale_non_negative_x10000` (`common/mod.rs:45`) com política explícita de ***skip-with-warning* por métrica** (`S4`, sem abortar o lote municipal em overflow extremo); corrigir `source_total_records` para `cnt as i64` municipal (`:2932`); e parametrizar `is_provisional = (*yr >= current_year)` incluindo `is_provisional = EXCLUDED.is_provisional` no `DO UPDATE` (`:2851-2855, 2935`).

### Fase 6B — Oportunidades Inéditas de Dados Abertos Zero-PII (`T7`, Arbitrado `S5`)

| Prioridade | Fonte & Acesso | Objeto Estocológico (`Cap. 92`) | Restrições Zero-PII / Codd / Anti-Goodhart |
| :--- | :--- | :--- | :--- |
| **`[P1]`** | **STN / Tesouro Transparente — `CAUC` (13 requisitos fiscais/constitucionais nos `5.570` municípios)** (CKAN Tesouro Transparente CSV sem chave; chaveamento `ibge7` garantido via planilha STN + `tabmun.csv`/`/ords/siconfi/tt/entes` de `siconfi.rs:38, 45`) | Fórum federal único pré-condição (`Cap. 92 §2`, `92:81`, *Bovens 2007*): espelha adimplência de RGF, RREO, DCA, SIOPS, SIOPE, CRP/RPPS e precatórios | Zero-PII; preservar **4 estados Codd** (`regular`, `irregular`, `suspenso_liminar`, `inapplicable`); manter fora de `s_gov_ppm`, **porém expor `cauc_suspenso_liminar_count`/`cauc_irregular_count` em `FiscalSolvencyOut`, `CityWiki` e `harness.rs` (`FdeState::Both`)** (`S5`) |
| **`[P1]`** | **MPS / `CADPREV` — `CRP` (Certificado de Regularidade Previdenciária) & Situação Atuarial de `RPPS` Municipais** (Dados Abertos CADPREV CSV sem chave, `ibge7`) | Garantia/escrow de solvência de longo prazo (`Cap. 92 §1`, `92:65`): separa `crp_administrativo`, `crp_judicial` (liminar mascarando passivo atuarial!), `irregular` e `Inapplicable` (`~3.420` muns exclusivamente RGPS) | Zero-PII; **RGPS-only = `Inapplicable`** (jamais `0` nem irregular); destacar `crp_judicial` em alertas `FiscalSolvencyOut`/`harness.rs`; selo lateral fora dos eixos |
| **`[P2]`** | **CNJ — Mapa Anual de Precatórios (`Resolução CNJ 303/2019`)** (Dados Abertos CNJ CSV/XLSX sem chave, `ibge7` de ente devedor: estoque vencido/a vencer e regime geral vs. especial) | Passivos judiciais acumulados fora da LOA anual repassados entre gestões (`92:65`) *(distinto de `DataJud` audiências em `parte5 §7.3`)* | Zero-PII (agregado municipal); **`MeasuredZero` apenas quando a remessa fechada do TJ listar `R$ 0,00`** para o `ibge7`, ausente = `ApplicableUnknown` (`S5`); selo lateral fora dos eixos |
